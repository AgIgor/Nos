// Versão web do motor (mesmo protocolo de android/java/br/nos/chat/nucleo). Só para teste:
// guarda histórico e chaves no localStorage e só recebe com a página aberta.
(() => {
// o primeiro é o principal; os outros só entram quando ele falha ou o par não aparece nele
const SERVIDORES = ['wss://broker.hivemq.com:8884/mqtt', 'wss://test.mosquitto.org:8081/mqtt', 'wss://broker.emqx.io:8084/mqtt'], KEEP = 480;
const REENVIO = [20, 60, 120, 300, 600, 900], RECONEXAO = [2, 5, 15, 30, 60, 120, 300], JANELA = 5, PARTE = 32768, MAX_PARTES = 64;
const utf = s => new TextEncoder().encode(s), txt = b => new TextDecoder().decode(b);
const b64 = b => { let s = ''; b = new Uint8Array(b); for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode(...b.subarray(i, i + 8192)); return btoa(s); }, de64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const hex = b => [...b].map(x => x.toString(16).padStart(2, '0')).join('');
const junta = (...a) => { const r = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { r.set(x, i); i += x.length; } return r; };
const S = crypto.subtle, EC = {name:'ECDH', namedCurve:'P-256'};
const novoId = () => b64(crypto.getRandomValues(new Uint8Array(12))).replace(/\+/g, '-').replace(/\//g, '_');
const hmac = async (k, d) => new Uint8Array(await S.sign('HMAC', await S.importKey('raw', k, {name:'HMAC', hash:'SHA-256'}, false, ['sign']), d));
const aes = (k, uso) => S.importKey('raw', k, 'AES-GCM', false, [uso]);
async function cifra(k, t, d) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return junta(iv, new Uint8Array(await S.encrypt({name:'AES-GCM', iv, additionalData:utf(t)}, await aes(k, 'encrypt'), d)));
}
const decifra = async (k, t, p) => new Uint8Array(await S.decrypt({name:'AES-GCM', iv:p.slice(0, 12), additionalData:utf(t)}, await aes(k, 'decrypt'), p.slice(12)));
async function chaveDoCodigo(c) {
  const k = await S.importKey('raw', utf(c.toLowerCase().replace(/[^a-z]+/g, ' ').trim()), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await S.deriveBits({name:'PBKDF2', hash:'SHA-256', salt:utf('nos-chat-2'), iterations:200000}, k, 256));
}
async function combina(secreta, pa, pb, souA, kc) {
  const k = await S.importKey('pkcs8', secreta, EC, false, ['deriveBits']), pub = await S.importKey('spki', souA ? pb : pa, EC, false, []);
  const z = new Uint8Array(await S.deriveBits({name:'ECDH', public:pub}, k, 256));
  const raiz = await hmac(new Uint8Array(await S.digest('SHA-256', junta(pa, pb, kc))), z);
  return {a:await hmac(raiz, utf('de a')), b:await hmac(raiz, utf('de b')), topico:'nos1/' + hex(await hmac(raiz, utf('topico'))).slice(0, 40)};
}

/** MQTT 3.1.1 mínimo sobre WebSocket. */
class Mqtt {
  constructor(url, limpa, cliente, tFim, fim, o) {
    this.o = o; this.pid = 0; this.buf = new Uint8Array(0); this.pronto = false; this.rx = Date.now();
    const w = this.w = new WebSocket(url, 'mqtt'); w.binaryType = 'arraybuffer';
    const s = x => { const b = utf(x); return junta(Uint8Array.of(b.length >> 8, b.length & 255), b); };
    this.s = s;
    w.onopen = () => this.manda(0x10, junta(s('MQTT'), Uint8Array.of(4, (tFim ? 0x2c : 0) | (limpa ? 2 : 0), KEEP >> 8, KEEP & 255), s(cliente),
      ...(tFim ? [s(tFim), Uint8Array.of(fim.length >> 8, fim.length & 255), fim] : [])));
    w.onmessage = e => { this.buf = junta(this.buf, new Uint8Array(e.data)); this.rx = Date.now(); this.le(); };
    w.onclose = () => { clearTimeout(this.prazo); if (!this.fim) { this.fim = true; o.caiu(this); } };
    this.prazo = setTimeout(() => this.corta(), 12000);
  }
  le() {
    for (;;) {
      const b = this.buf; let n = 0, i = 1, x;
      do { if (i >= b.length) return; x = b[i]; n |= (x & 127) << 7 * (i - 1); i++; } while (x & 128);
      if (b.length < i + n) return;
      const p = b.slice(i, i + n), c = b[0]; this.buf = b.slice(i + n);
      if (c >> 4 === 2) { clearTimeout(this.prazo); if (p[1]) return this.corta(); this.pronto = true; this.o.abriu(this); }
      else if (c >> 4 === 4) this.o.aceite(this, p[0] << 8 | p[1]);
      else if (c >> 4 === 3) {
        const l = p[0] << 8 | p[1], q = c >> 1 & 3, id = p.slice(2 + l, 4 + l);
        this.o.chegou(this, txt(p.slice(2, 2 + l)), p.slice(2 + l + (q ? 2 : 0))).then(() => q && this.manda(0x40, id));
      }
    }
  }
  manda(c, p) {
    if (this.w.readyState !== 1) return;
    const t = []; let n = p.length; do { const x = n % 128; n = Math.floor(n / 128); t.push(n ? x | 128 : x); } while (n);
    this.w.send(junta(Uint8Array.of(c, ...t), p));
  }
  id() { return this.pid = this.pid % 65535 + 1; }
  publica(t, d, qos, ret) { const i = qos ? this.id() : 0; this.manda(0x30 | qos << 1 | (ret ? 1 : 0), junta(this.s(t), qos ? Uint8Array.of(i >> 8, i & 255) : new Uint8Array(0), d)); return i; }
  assina(...ts) { const i = this.id(); this.manda(0x82, junta(Uint8Array.of(i >> 8, i & 255), ...ts.map(t => junta(this.s(t), Uint8Array.of(1))))); }
  larga(t) { const i = this.id(); this.manda(0xa2, junta(Uint8Array.of(i >> 8, i & 255), this.s(t))); }
  ping() { this.manda(0xc0, new Uint8Array(0)); }
  encerra() { this.fim = true; this.manda(0xe0, new Uint8Array(0)); this.w.close(); clearTimeout(this.prazo); }
  corta() { if (!this.fim) { this.fim = true; this.w.close(); clearTimeout(this.prazo); this.o.caiu(this); } }
}

/** Todas as operações passam por uma fila única, como no Java. */
class Motor {
  constructor(d, salva, evento, fotos = memoria()) {
    d.partes ||= {}; d.itens ||= {};
    Object.assign(this, {d, salva, evento, fotos, par:-1, envios:new Map(), pids:new Map(), servidores:[...SERVIDORES], semPrincipal:10, semPar:30, pareando:8, sobra:20, ligado:false, fora:0,
      elos:[0, 1, 2].map(n => ({n, m:null, par:-1, ps:0, po:0, ses:0, ordem:0, falhas:0, quero:!n, sozinho:0, junto:0})), visivelV:false, erro:'', fila:Promise.resolve()});
    this.carrega();
    this.pulso = setInterval(() => this.bate(), 120000); this.pulso.unref?.();
  }
  faz(f) { return this.fila = this.fila.then(f).catch(e => console.warn('motor:', e)); }
  depois(s, f) { const t = setTimeout(() => this.faz(f), s * 1000); t.unref?.(); return t; }
  get c() { return this.d.cfg; }
  carrega() {
    const c = this.c; this.top = c.topico; this.papel = c.papel;
    if (this.top) { const a = de64(c.chaveA), b = de64(c.chaveB); [this.minha, this.dele] = c.papel === 'a' ? [a, b] : [b, a]; }
    this.kc = c.chaveCodigo ? de64(c.chaveCodigo) : null; this.topOla = c.topicoOla || null; this.kOla = c.chaveOla ? de64(c.chaveOla) : null;
  }
  get outro() { return this.papel === 'a' ? 'b' : 'a'; }
  bate() {
    this.faz(() => {
      if (!this.ligado) return; const t = Date.now();
      for (const e of this.elos) { const m = e.m; if (m?.pronto) { m.ping(); setTimeout(() => { if (e.m === m && m.rx < t) m.corta(); }, 8000); } }
      return this.conecta().then(() => this.varre());
    });
  }
  liga() { this.faz(() => { this.ligado = true; return this.conecta(); }); }
  parear(cod, papel) {
    return this.faz(async () => {
      this.solta(true); this.apagaChaves(); const c = this.c, k = await S.generateKey(EC, true, ['deriveBits']);
      const kc = await chaveDoCodigo(cod);
      Object.assign(c, {papel, codigo:cod, cliente:'nos' + novoId(), secreta:b64(await S.exportKey('pkcs8', k.privateKey)), publica:b64(await S.exportKey('spki', k.publicKey)),
        chaveCodigo:b64(kc), chaveOla:b64(await hmac(kc, utf('ola'))), topicoOla:'nos1/p/' + hex(await hmac(kc, utf('topico'))).slice(0, 40)});
      if (Object.values(this.d.itens).some(i => i.d)) c.sos = 1;
      this.salva(); this.carrega(); this.ligado = true; this.fora = 0; this.semFalhas(); await this.conecta();
    });
  }
  // itens compartilhados: vale a edição mais recente; "eu" e "par" trocam de lado ao chegar
  salvarItem(id, tipo, dados) {
    return this.faz(() => {
      const I = this.d.itens, i = {id, tipo, v:Math.max(Date.now(), (I[id]?.v || 0) + 1), r:novoId().slice(0, 6)}; if (dados) i.d = JSON.parse(dados);
      I[id] = i; for (const k of Object.keys(this.d.fila)) if (k.startsWith(id + '~')) this.tira(k);
      if (this.top) this.poe(id + '~' + i.v, {k:'it', l:[i]}); this.salva(); this.evento({k:'it', l:[i], meu:true}); return this.varre();
    });
  }
  compartilharItens() {
    return this.faz(() => {
      if (!this.top) return;
      for (const v of [5, 6, 7]) { const l = Object.values(this.d.itens).filter(i => exige(i.tipo) === v); for (let i = 0; i < l.length; i += 25) this.poe(novoId(), {k:'it', l:l.slice(i, i + 25), tudo:1}); }
      delete this.c.sos; this.salva(); return this.varre();
    });
  }
  recebeItens(o) {
    const novos = [], troca = {eu:'par', par:'eu'};
    for (const i of o.l) {
      const era = this.d.itens[i.id]; if (!/^[\w-]{4,40}$/.test(i.id) || !/^[a-z]{1,12}$/.test(i.tipo) || era && (i.v < era.v || i.v === era.v && i.r <= era.r)) continue;
      const n = {id:i.id, tipo:i.tipo, v:i.v, r:i.r}; if (i.d) { n.d = {...i.d}; for (const k of ['resp', 'por', 'feitoPor', 'pagou']) if (troca[n.d[k]]) n.d[k] = troca[n.d[k]]; }
      this.d.itens[i.id] = n; novos.push({...n, era:era?.d});
    }
    if (novos.length) this.evento({k:'it', l:novos, meu:false, tudo:!!o.tudo});
  }
  apagaChaves() {
    for (const k of ['papel', 'secreta', 'publica', 'publicaDele', 'cliente', 'codigo', 'chaveCodigo', 'chaveOla', 'topicoOla', 'topico', 'chaveA', 'chaveB', 'visto', 'vDele', 'fraseDele', 'modoDele', 'avDele']) delete this.c[k];
    for (const e of this.elos) { e.ps = e.po = 0; e.par = -1; } this.par = -1;
  }
  desfazer() {
    return this.faz(() => {
      if (this.top && this.elos[0].m?.pronto) this.esquece(this.elos[0]);
      this.solta(true); this.apagaChaves(); this.d.fila = {}; this.envios.clear(); this.salva(); this.carrega();
    });
  }
  semFalhas() { for (const e of this.elos) e.falhas = 0; }
  // o servidor mais acima em que o par está; sem ele em nenhum, o mais acima em que estou
  rota() { const l = this.elos.filter(e => e.m?.pronto); return l.find(e => e.par > 0) || l[0]; }
  mudaPar(e, p) {
    if (p > 0 && e.par <= 0) e.junto = Date.now(); if (p <= 0 && e.par > 0) e.sozinho = Date.now();
    e.par = p; this.par = Math.max(-1, ...this.elos.filter(x => x.m?.pronto).map(x => x.par));
  }
  async conecta() { for (const e of this.elos) await this.conectaElo(e); await this.fiscaliza(); }
  async conectaElo(e) {
    if (!this.ligado || !e.quero || e.m || !(this.top || this.topOla)) return;
    clearTimeout(e.tRec); e.ses = Math.max(Date.now(), e.ses + 1); e.ordem = 0;
    const t = this.top && this.top + '/' + this.papel + '/s', fim = t && await cifra(this.minha, t, utf(JSON.stringify({on:0, s:e.ses})));
    e.m = new Mqtt(this.servidores[e.n], e.n > 0, this.c.cliente, t, fim, {
      abriu: m => this.faz(() => this.abriu(e, m)),
      caiu: m => this.faz(async () => { if (e.m !== m) return; e.m = null; this.mudaPar(e, -1); this.erro = 'servidor não respondeu'; if (e.quero) e.tRec = this.depois(RECONEXAO[Math.min(e.falhas++, 6)], () => this.conectaElo(e)); await this.fiscaliza(); return this.varre(); }),
      aceite: (m, p) => this.faz(() => { const i = m === this.rotaAtual && this.pids.get(p); if (!i) return; this.pids.delete(p); const x = this.envios.get(i); if (x) x.voando = false; this.sobe(i, 1); return this.varre(); }),
      chegou: (m, t, d) => this.faz(() => { if (e.m === m) return this.recebe(e, t, d); }),
    });
    this.estado();
  }
  async abriu(e, m) {
    if (e.m !== m) return; this.erro = ''; e.sozinho = Date.now();
    if (this.topOla) { m.assina(this.topOla); await this.ola(); }
    if (this.top) {
      m.assina(this.top + '/' + this.papel, this.top + '/' + this.outro + '/s', this.top + '/' + this.papel + '/s');
      await this.status(e); await this.varre();
      this.depois(4, () => { if (e.m === m) { e.falhas = 0; if (e.par < 0) { this.mudaPar(e, 0); this.estado(); } } });
    }
    await this.fiscaliza(); this.estado();
  }
  // decide se as reservas são necessárias; as regras estão explicadas no Java
  async fiscaliza() {
    clearTimeout(this.tVig); if (!this.ligado || !(this.top || this.topOla)) return;
    const [p, r, u] = this.elos, agora = Date.now(), on = x => !!x.m?.pronto; let falta;
    if (on(p)) this.fora = 0; else this.fora ||= agora;
    const junto = on(p) && p.par > 0;
    if (junto) falta = r.quero || u.quero ? p.junto + this.sobra * 1000 - agora : Infinity;
    else falta = r.quero ? Infinity : (on(p) ? p.sozinho + (this.top ? this.semPar : this.pareando) * 1000 : this.fora + this.semPrincipal * 1000) - agora;
    if (falta <= 0) { await this.quer(r, !junto); if (junto) await this.quer(u, false); }
    if (!on(p) && r.quero && !on(r) && r.falhas > 0) await this.quer(u, true); else if (on(r) && (on(p) || r.par > 0)) await this.quer(u, false);
    if (falta > 0 && falta < Infinity) this.tVig = this.depois(falta / 1000 + .05, () => this.fiscaliza());
  }
  async quer(e, sim) { if (e.quero === sim) return; e.quero = sim; e.falhas = 0; if (sim) return this.conectaElo(e); this.soltaElo(e, true); return this.varre(); }
  esquece(e) { e.m.publica(this.top + '/' + this.papel + '/s', new Uint8Array(0), 1, true); }
  solta(edu) { clearTimeout(this.tVig); clearTimeout(this.tOla); for (const e of this.elos) this.soltaElo(e, edu); this.estado(); }
  soltaElo(e, edu) { clearTimeout(e.tRec); const m = e.m; if (m?.pronto && edu && e.n && this.top) this.esquece(e); e.m = null; this.mudaPar(e, -1); if (m) edu ? m.encerra() : m.corta(); }
  async manda(e, t, o, qos = 1, ret = false) { if (!e?.m?.pronto) return 0; const d = await cifra(this.minha, t, utf(JSON.stringify(o))); return e.m ? e.m.publica(t, d, qos, ret) : 0; }
  async status(so) { if (this.top) for (const e of so ? [so] : this.elos) await this.manda(e, this.top + '/' + this.papel + '/s', {on:this.visivelV ? 2 : 1, s:e.ses, n:++e.ordem, v:7, nome:this.c.eu || '', frase:frase(this.c.frase), modo:modo(this.c.modo), av:avatar(this.c.av)}, 1, true); }
  visivel(v) { this.faz(async () => { if (this.visivelV === v) return; this.visivelV = v; await this.status(); if (v) { await this.lidas(); this.estado(); } }); }

  async ola() { clearTimeout(this.tOla); if (!this.rota() || !this.topOla) return; await this.mandaOla(); if (!this.top) this.tOla = this.depois(3, () => this.ola()); }
  async mandaOla() {
    const d = await cifra(this.kOla, this.topOla, utf(JSON.stringify({r:this.papel, pk:this.c.publica, v:this.c.publicaDele || '', f:this.top ? 1 : 0})));
    for (const e of this.elos) if (e.m?.pronto) e.m.publica(this.topOla, d, 1, false);
  }
  async recebeOla(d) {
    const c = this.c, o = JSON.parse(txt(await decifra(this.kOla, this.topOla, d)));
    if (o.r === this.papel) return;
    if (this.top) { if (o.pk === c.publicaDele && !o.f) await this.mandaOla(); return; }
    const a = this.papel === 'a', eu = de64(c.publica), ele = de64(o.pk);
    const s = await combina(de64(c.secreta), a ? eu : ele, a ? ele : eu, a, this.kc);
    c.publicaDele = o.pk; if (o.v !== c.publica) { this.salva(); return this.mandaOla(); }
    Object.assign(c, {chaveA:b64(s.a), chaveB:b64(s.b), topico:s.topico}); delete c.secreta; this.salva(); this.carrega();
    await this.mandaOla(); this.evento({k:'pareado'}); this.solta(true); this.semFalhas(); await this.conecta();
  }
  async recebe(e, t, d) {
    if (t === this.topOla) return this.recebeOla(d);
    const T = this.top; if (!T || !t.startsWith(T)) return;
    if (t === T + '/' + this.papel + '/s') {
      if (!d.length) return; let o = null; try { o = JSON.parse(txt(await decifra(this.minha, t, d))); } catch {}
      if (!o || o.s < e.ses && !o.on) await this.status(e); return;
    }
    if (!d.length) { if (t.endsWith('/s') && e.par !== 0) { this.mudaPar(e, 0); await this.fiscaliza(); this.estado(); } return; }
    let o; try { o = JSON.parse(txt(await decifra(this.dele, t, d))); } catch { return; }
    if (this.topOla) { for (const x of this.elos) if (x.m?.pronto) x.m.larga(this.topOla); for (const k of ['codigo', 'chaveCodigo', 'chaveOla', 'topicoOla']) delete this.c[k]; this.salva(); this.carrega(); }
    if (t.endsWith('/s')) return this.recebeStatus(e, o);
    if (o.k === 'dig') { this.evento({k:'dig', on:true}); clearTimeout(this.tDig); this.tDig = setTimeout(() => this.evento({k:'dig', on:false}), 5000); return; }
    if (o.k === 'ack') { this.c.visto = Date.now(); 
      if (this.tira(o.i)) {
        const id = o.i.split('.')[0], resta = Object.keys(this.d.fila).filter(k => k.split('.')[0] === id).length, m = id !== o.i && this.msg(id);
        if (m) this.evento({k:'ft', id, feito:m.foto.n - resta, tot:m.foto.n});
        if (!resta) this.sobe(id, 2);
      }
      this.salva(); return this.varre(); }
    const D = this.d;
    if (!D.ids[o.i]) {
      if (o.k === 'msg') {
        const m = {id:o.id, eu:0, txt:o.txt, t:o.t, st:2}; if (o.rep) m.rep = o.rep;
        const extra = o.foto && semBytes(o.foto);
        if (extra) { m.foto = o.foto.tipo === 'wink' ? {tipo:'wink', q:String(o.foto.q).replace(/[^a-z]/g, '')} : {tipo:'toque'}; m.fotoOk = 1; }
        else if (o.foto) { if (!(o.foto.n > 0 && o.foto.n <= MAX_PARTES)) return; const {tipo, dur, onda, w, h, tam, n, mini} = o.foto; m.foto = tipo === 'audio' ? {tipo, dur:+dur, onda:/^\d{0,60}$/.test(onda) ? onda : '', tam, n} : {w:+w, h:+h, tam, n, mini:/^[\w+/=]{0,6000}$/.test(mini) ? mini : ''}; m.fotoOk = 0; }
        D.msgs.push(m);
        clearTimeout(this.tDig); this.evento({k:'dig', on:false}); this.evento({k:'msg', m:{...m}, visivel:this.visivelV});
        if (m.foto && !extra) await this.confere(m.id); this.logo();
      } else if (o.k === 'pt') {
        const b = de64(o.d);
        if (o.n >= 0 && o.n < MAX_PARTES && b.length <= PARTE && (this.msg(o.id) || !D.ids[o.id])) {
          await this.fotos.put(o.id + '.' + o.n, b); (D.partes[o.id] ||= {})[o.n] = 1; await this.confere(o.id);
        }
      } else if (o.k === 'it') this.recebeItens(o);
      else if (o.k === 're') {
        const m = this.msg(o.id); if (!m && !D.ids[o.id]) return;
        if (m && o.t >= (m.ret || 0)) { m.re = o.e; m.ret = o.t; this.evento({k:'re', id:o.id, e:o.e}); }
      } else if (o.k === 'lida') o.ids.forEach(i => this.sobe(i, 3));
      D.ids[o.i] = 1; this.salva();
    }
    this.c.visto = Date.now(); await this.manda(e, T + '/' + this.outro, {k:'ack', i:o.i});
  }
  async recebeStatus(e, o) {
    const n = o.n ?? Infinity; if (o.s < e.ps || o.s === e.ps && n < e.po) return;
    e.ps = o.s; e.po = n; const antes = this.par, v0 = this.c.vDele; const chegou = e.par <= 0; this.mudaPar(e, o.on); if (chegou && e.par > 0 && e.n) await this.status(e); // o EMQX não entrega o status guardado a quem chega depois
   
    if (this.par > 0 || antes > 0) this.c.visto = Date.now();
    if ('n' in o) Object.assign(this.c, {vDele:o.v || 1, fraseDele:frase(o.frase), modoDele:modo(o.modo), avDele:avatar(o.av)});
    if (o.nome && o.nome !== this.c.nomeDele) { this.c.nomeDele = o.nome; this.evento({k:'nome', nome:o.nome}); }
    this.salva(); if (this.par > 0 && (antes <= 0 || v0 !== this.c.vDele)) this.envios.clear(); await this.varre(); await this.fiscaliza();
  }
  logo() { if (this.visivelV) { clearTimeout(this.tLe); this.tLe = this.depois(.25, () => this.visivelV && this.lidas()); } }
  async confere(id) {
    const m = this.msg(id), p = Object.keys(this.d.partes[id] || {}); if (!m?.foto || m.fotoOk) return;
    const n = m.foto.n; if (p.length < n) return this.evento({k:'ft', id, feito:p.length, tot:n});
    const bs = []; for (let i = 0; i < n; i++) bs.push(await this.fotos.get(id + '.' + i));
    await this.fotos.put(id, junta(...bs)); for (let i = 0; i < n; i++) await this.fotos.del(id + '.' + i);
    delete this.d.partes[id]; m.fotoOk = 1; this.salva(); this.evento({k:'ft', id, feito:n, tot:n, ok:true}); this.logo();
  }
  enviarFoto(jpeg, w, h, mini, t, rep) { this.anexa(jpeg, {w, h, mini}, t, rep); }
  enviarAudio(som, dur, onda, rep) { this.anexa(som, {tipo:'audio', dur, onda}, '', rep); }
  anexa(jpeg, dados, t, rep) {
    this.faz(async () => {
      const n = Math.ceil(jpeg.length / PARTE); if (n < 1 || n > MAX_PARTES) return;
      const id = novoId(), foto = {...dados, tam:jpeg.length, n}, m = {id, eu:1, txt:t, t:Date.now(), st:0, foto, fotoOk:1}, e = {k:'msg', id, txt:t, t:m.t, foto};
      if (rep) m.rep = e.rep = rep;
      await this.fotos.put(id, jpeg); this.d.ids[id] = 1; this.d.msgs.push(m); this.poe(id, e);
      for (let i = 0; i < n; i++) this.d.fila[id + '.' + i] = {k:'pt', id, n:i, i:id + '.' + i};
      this.salva(); this.evento({k:'msg', m:{...m}}); return this.varre();
    });
  }
  chamarAtencao() { this.faz(() => { const t = Date.now(); if (t - (this.ultToque || 0) < 15000) return; this.ultToque = t; return this.extra({tipo:'toque'}); }); }
  enviarWink(q) { this.faz(() => this.extra({tipo:'wink', q})); }
  extra(foto) { const m = {id:novoId(), eu:1, txt:'', t:Date.now(), st:0, foto, fotoOk:1}; this.d.ids[m.id] = 1; this.d.msgs.push(m); this.poe(m.id, {k:'msg', id:m.id, txt:'', t:m.t, foto}); this.evento({k:'msg', m:{...m}}); return this.varre(); }
  msg(id) { return this.d.msgs.find(m => m.id === id); }
  tira(i) { this.envios.delete(i); const h = i in this.d.fila; delete this.d.fila[i]; return h; }
  sobe(id, st) { const m = this.msg(id); if (!m || !m.eu || m.st >= st) return; m.st = st; this.evento({k:'st', id, st}); if (st === 3) this.tira(id); this.salva(); }
  async lidas() {
    const ids = this.d.msgs.filter(m => !m.eu && m.st < 3 && (!m.foto || m.fotoOk)).map(m => (m.st = 3, m.id));
    for (let i = 0; i < ids.length; i += 100) this.poe(novoId(), {k:'lida', ids:ids.slice(i, i + 100)});
    if (ids.length) await this.varre();
  }
  poe(i, o) { this.d.fila[i] = {...o, i}; this.salva(); }
  async varre() {
    clearTimeout(this.tVar); const r = this.rota();
    if (r && r.m !== this.rotaAtual) { this.rotaAtual = r.m; this.envios.clear(); this.pids.clear(); } // mudou o caminho: o que não foi confirmado sai de novo
    if (r && this.top) {
      const agora = Date.now(); let prox = Infinity, v = 0;
      for (const e of this.envios.values()) if (e.voando && e.prox > agora) v++;
      const tudo = Object.entries(this.d.fila).filter(([, o]) => o.k !== 'it' || this.c.vDele >= exige(o.l[0].tipo)), pt = ([, o]) => o.k === 'pt';
      for (let [i, o] of [...tudo.filter(x => !pt(x)), ...(this.par > 0 ? tudo.filter(pt) : [])]) {
        let e = this.envios.get(i); if (!e) this.envios.set(i, e = {n:0, prox:0});
        if (e.prox <= agora) {
          if (v >= JANELA) break;
          if (o.k === 'pt') { const f = await this.fotos.get(o.id); if (!f) { this.tira(i); continue; } o = {...o, d:b64(f.slice(o.n * PARTE, (o.n + 1) * PARTE))}; }
          v++; e.voando = true;
          const p = await this.manda(r, this.top + '/' + this.outro, o); if (p) this.pids.set(p, i);
          e.prox = agora + 1000 * REENVIO[Math.min(e.n++, 5)];
        }
        prox = Math.min(prox, e.prox);
      }
      if (prox < Infinity) this.tVar = this.depois((prox - agora) / 1000, () => this.varre());
    }
    this.estado();
  }
  estado() {
    const p = Object.entries(this.d.fila).filter(([, o]) => o.k === 'msg' || o.k === 'pt'), x = p.map(([i]) => this.envios.get(i)?.prox).filter(Boolean);
    this.evento({k:'estado', con:!!this.rota(), srv:this.rota()?.n ?? -1, par:this.par, visto:this.c.visto || 0, pend:new Set(p.map(([i]) => i.split('.')[0])).size, fotos:this.c.vDele > 1, audios:this.c.vDele > 2, extras:this.c.vDele > 3, tarefas:this.c.vDele > 4, gastos:this.c.vDele > 5, bicho:this.c.vDele > 6, itens:Object.values(this.d.fila).filter(o => o.k === 'it').length, sos:!!this.c.sos, frase:this.c.fraseDele || '', av:this.c.avDele || '', modo:this.c.modoDele || 0, prox:x.length ? Math.min(...x) : 0, erro:this.erro});
  }
  enviar(t, rep) {
    this.faz(() => {
      const m = {id:novoId(), eu:1, txt:t, t:Date.now(), st:0}; if (rep) m.rep = rep;
      this.d.ids[m.id] = 1; this.d.msgs.push(m); const e = {k:'msg', id:m.id, txt:t, t:m.t}; if (rep) e.rep = rep;
      this.poe(m.id, e); this.evento({k:'msg', m:{...m}}); return this.varre();
    });
  }
  reagir(id, e) { this.faz(() => { const m = this.msg(id), t = Date.now(); if (m) { m.re = e; m.ret = t; } this.poe(novoId(), {k:'re', id, e, t}); this.evento({k:'re', id, e}); return this.varre(); }); }
  apagar(id) { this.faz(() => { this.d.msgs = this.d.msgs.filter(m => m.id !== id); for (const k of Object.keys(this.d.fila)) if (k.split('.')[0] === id) this.tira(k); this.salva(); this.estado(); return this.fotos.del(id); }); }
  limpar() { this.faz(() => { this.d.msgs = []; for (const k of Object.keys(this.d.fila)) if (this.d.fila[k].k !== 'it') this.tira(k); this.salva(); this.estado(); }); }
  digitando() { this.faz(() => { if (this.top && this.par > 0) return this.manda(this.rota(), this.top + '/' + this.outro, {k:'dig'}, 0); }); }
  tentar() { this.faz(async () => { this.envios.clear(); if (!this.elos[0].m) { this.semFalhas(); await this.conecta(); } return this.varre(); }); }
}
const semBytes = f => f.tipo === 'toque' || f.tipo === 'wink', frase = s => String(s || '').replace(/\s+/g, ' ').trim().slice(0, 80), modo = x => /^[0-3]$/.test(x) ? +x : 0;
const avatar = x => /^[a-z0-9]{1,12}$/.test(x) ? x : ''; // só o nome do desenho
const exige = tipo => tipo === 'tarefa' || tipo === 'lista' ? 5 : tipo === 'bicho' ? 7 : 6; // versão que o par precisa ter para entender o item
const vazio = () => ({cfg:{}, msgs:[], fila:{}, ids:{}, partes:{}, itens:{}});
const memoria = () => { const m = new Map(); return {get:async k => m.get(k), put:async (k, v) => void m.set(k, v), del:async k => void m.delete(k)}; };
function indexado(nome) {
  const db = new Promise((ok, no) => { const r = indexedDB.open(nome, 1); r.onupgradeneeded = () => r.result.createObjectStore('f'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
  const op = (modo, f) => db.then(d => new Promise((ok, no) => { const r = f(d.transaction('f', modo).objectStore('f')); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); }));
  return {get:k => op('readonly', s => s.get(k)), put:(k, v) => op('readwrite', s => s.put(v, k)), del:k => op('readwrite', s => s.delete(k))};
}

/** A mesma ponte que o app Android oferece à página. ?p=2 no endereço abre outra pessoa no mesmo navegador. */
function criaPonte() {
  const chave = 'nos' + (new URLSearchParams(location.search).get('p') || '');
  let d = vazio(); try { d = JSON.parse(localStorage.getItem(chave)) || d; } catch {}
  const salva = () => { try { localStorage.setItem(chave, JSON.stringify(d)); } catch (e) { console.warn(e); } };
  const fotos = indexado(chave), urls = {}, m = new Motor(d, salva, e => window.recebe?.(e), fotos), c = d.cfg;
  let conversa = false; const ve = () => m.visivel(conversa && document.visibilityState === 'visible');
  document.addEventListener('visibilitychange', ve); addEventListener('online', () => m.tentar());
  return {
    inicio: () => { m.liga(); return JSON.stringify({pareado:!!c.topico, papel:c.papel || '', codigo:c.codigo || '', eu:c.eu || '', par:c.par || c.nomeDele || 'Seu par', apelido:!!c.par, cor:+(c.cor || 0),
      notif:c.notif !== '0', previa:c.previa !== '0', treme:c.treme !== '0', frase:c.frase || '', av:c.av || '', bicho:c.bicho !== '0', modo:+(c.modo || 0), msgs:d.msgs.slice(-100), lista:Object.values(d.itens), sis:{aviso:true, bateria:true}, versao:'web'}); },
    antes: id => { const i = d.msgs.findIndex(x => x.id === id); return JSON.stringify(i < 1 ? [] : d.msgs.slice(Math.max(0, i - 100), i)); },
    criar: x => { m.parear(x, 'a'); }, entrar: x => { m.parear(x, 'b'); }, desfazer: () => { m.desfazer(); delete c.par; delete c.nomeDele; salva(); },
    enviarFoto: (t, r) => { const f = globalThis.fotoPronta(); m.enviarFoto(f.bytes, f.w, f.h, f.mini, t, r); },
    enviarAudio: (a, r) => m.enviarAudio(a.bytes, a.dur, a.onda, r),
    salvarItem: (i, t, x) => { m.salvarItem(i, t, x); }, compartilharItens: () => { m.compartilharItens(); },
    chamarAtencao: () => m.chamarAtencao(), enviarWink: q => m.enviarWink(q),
    urlFoto: id => urls[id] ||= fotos.get(id).then(b => URL.createObjectURL(new Blob([b], {type:'image/jpeg'}))),
    enviar: (t, r) => m.enviar(t, r), reagir: (i, e) => m.reagir(i, e), apagar: i => m.apagar(i), limpar: () => m.limpar(), digitando: () => m.digitando(), tentar: () => m.tentar(),
    estado: () => m.faz(() => m.estado()), naConversa: v => { conversa = v; ve(); },
    ajuste: (k, v) => { if (v) c[k] = v; else delete c[k]; salva(); if (['eu', 'frase', 'modo', 'av'].includes(k)) m.faz(() => m.status()); },
    copiar: t => { navigator.clipboard?.writeText(t).catch(() => {}); }, liberar: () => {}, atualizar: () => {}, procurar: () => {},
  };
}
globalThis.NosWeb = {Motor, vazio, chaveDoCodigo, hex, criaPonte};
})();
