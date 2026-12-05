// Pagina di consenso OAuth per collegare un assistente (server MCP) a DigitalScoreboard.
// Supabase Auth manda qui l'utente con ?authorization_id=...; qui si accede con Apple,
// si legge la richiesta e si approva o si rifiuta.
//
// Regole che questo file rispetta (non toglierle senza ripensare il perché):
// - la sessione vive solo in memoria (persistSession: false): su questa origine ci sono
//   altri progetti pubblici, quindi niente localStorage, sessionStorage o cookie;
// - tutto ciò che arriva da Supabase (nome del client, email, indirizzi) finisce nella
//   pagina solo come textContent, mai come HTML;
// - nessun token, risposta di Apple, sessione o oggetto d'errore viene scritto in console
//   o in pagina: dell'errore si mostra al massimo un codice breve.

const SUPABASE_URL = 'https://sktpuvotvqladimjahun.supabase.co';
// Chiave publishable: pubblica per progetto (gli accessi veri li decide la RLS).
const SUPABASE_PUBLISHABLE_KEY = 'sb_publishable_oVMHGqFG89x3EQDhUUj0WQ_Ge57Kygs';
const SUPABASE_JS = 'https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2.118.0/+esm';

// Services ID di Apple (accanto al bundle ID dell'app nei client ID del provider Apple di
// Supabase) e pagina di ritorno registrata per quel Services ID.
const APPLE_CLIENT_ID = 'dev.sebdemichelis.gametracker.web';
const APPLE_REDIRECT_URI = 'https://deeeemiss.github.io/podio-privacy/consenso/';

// Supabase genera 32 caratteri alfanumerici. L'SDK mette l'id nel percorso della richiesta
// senza codificarlo: va accettato solo ciò che ha davvero questa forma.
const FORMA_AUTHORIZATION_ID = /^[A-Za-z0-9]{8,64}$/;

const $ = (id) => document.getElementById(id);
const ui = {
  stato: $('stato'),
  errore: $('errore'),
  accesso: $('accesso'),
  btnApple: $('btn-apple'),
  consenso: $('consenso'),
  cliente: $('cliente'),
  rigaAccount: $('riga-account'),
  account: $('account'),
  destinazione: $('destinazione'),
  btnConsenti: $('btn-consenti'),
  btnRifiuta: $('btn-rifiuta'),
};

// ---------- Interfaccia ----------

function mostraStato(testo) {
  ui.stato.textContent = testo;
}

function mostraErrore(testo) {
  ui.errore.textContent = testo;
}

// Mostra un solo pannello (o nessuno) e porta il focus sul suo titolo.
function mostraPannello(pannello) {
  ui.accesso.hidden = pannello !== ui.accesso;
  ui.consenso.hidden = pannello !== ui.consenso;
  if (pannello) pannello.querySelector('h2').focus();
}

// Fine della strada: nessun pulsante, solo il motivo.
function interrompi(messaggio) {
  mostraStato('');
  mostraErrore(messaggio);
  mostraPannello(null);
}

// Eccezione imprevista: niente dettagli (potrebbero contenere dati dell'accesso).
function guasto() {
  interrompi('Qualcosa è andato storto. Ricarica la pagina e riprova.');
}

// ---------- Testi che arrivano da fuori ----------

// Toglie caratteri di controllo e di direzione (il nome del client lo sceglie chi lo
// registra: non deve poter nascondere o invertire parti del testo) e lo accorcia.
function pulisci(valore, massimo) {
  const testo = String(valore ?? '')
    .replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
    .trim();
  return Array.from(testo).slice(0, massimo).join('');
}

const HOST_LOCALI = new Set(['localhost', '127.0.0.1', '[::1]']);

// Indirizzo di ritorno ammesso: https oppure http verso il computer stesso (RFC 8252, qualsiasi
// porta: è il caso di Claude Code). Tutto il resto è rifiutato, anche gli schemi di app come
// vscode:// o smb://: con la registrazione dinamica l'indirizzo lo sceglie chi registra il
// client, e viene seguito anche quando l'utente preme «Rifiuta». Restituisce l'URL o null.
function indirizzoAmmesso(indirizzo) {
  try {
    const url = new URL(indirizzo);
    if (url.protocol === 'https:') return url;
    if (url.protocol === 'http:' && HOST_LOCALI.has(url.hostname)) return url;
    return null;
  } catch {
    return null;
  }
}

// Dell'errore si mostra un testo italiano scelto da noi; del codice solo se ha la forma di un codice.
function conCodice(testo, errore) {
  const codice = errore?.code ?? errore?.error;
  return typeof codice === 'string' && /^[a-z_]{3,48}$/.test(codice) ? `${testo} (codice: ${codice})` : testo;
}

// Supabase risponde 400 anche quando l'Origin della richiesta non coincide con il Site URL
// ("unauthorized request origin"): è un errore di configurazione, non una richiesta scaduta.
// Il messaggio serve solo a distinguere i due casi, non viene mostrato.
function origineNonAutorizzata(errore) {
  return errore?.status === 400 && /origin/i.test(String(errore.message ?? ''));
}

const MESSAGGIO_ORIGINE =
  'La configurazione del collegamento non è corretta: Supabase non autorizza questo indirizzo. Avvisa chi gestisce DigitalScoreboard.';

// ---------- Nonce ----------

function casuale(byte) {
  const valori = crypto.getRandomValues(new Uint8Array(byte));
  return Array.from(valori, (v) => v.toString(16).padStart(2, '0')).join('');
}

// SHA-256 in esadecimale minuscolo: Supabase confronta questo valore con il nonce dentro
// l'id_token, quindi è questo che va dato ad Apple (a Supabase va il nonce originale).
async function sha256Hex(testo) {
  const impronta = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(testo));
  return Array.from(new Uint8Array(impronta), (v) => v.toString(16).padStart(2, '0')).join('');
}

// ---------- Flusso ----------

async function avvia() {
  // frame-ancestors non si può dichiarare in un <meta>: una pagina di consenso dentro il
  // frame di un'altra potrebbe far premere «Consenti» a un utente ingannato.
  let incorniciata = true;
  try {
    incorniciata = window.top !== window.self;
  } catch {
    incorniciata = true;
  }
  if (incorniciata) {
    interrompi('Per sicurezza questa pagina non si può aprire dentro un’altra pagina. Aprila direttamente nel browser.');
    return;
  }

  const authorizationId = new URLSearchParams(window.location.search).get('authorization_id');
  if (!authorizationId) {
    interrompi('Link non valido: manca il codice della richiesta. Torna all’app che ti ha mandato qui e riprova.');
    return;
  }
  if (!FORMA_AUTHORIZATION_ID.test(authorizationId)) {
    interrompi('Link non valido: il codice della richiesta non è corretto. Torna all’app che ti ha mandato qui e riprova.');
    return;
  }

  let createClient;
  try {
    ({ createClient } = await import(SUPABASE_JS));
  } catch {
    interrompi('Non riesco a caricare i componenti della pagina. Controlla la connessione e ricarica.');
    return;
  }

  // Sessione solo in memoria: con persistSession false l'SDK non tocca localStorage.
  const supabase = createClient(SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY, {
    auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
  });

  let tentativoApple = null; // { nonce, state } dell'accesso pronto per il prossimo clic
  let origineMostrata = null; // origine di redirect_uri, quella che l'utente ha visto prima di decidere

  // Prepara Apple prima del clic: l'hash è asincrono e, se lo aspettassimo dentro il gestore
  // del clic, il browser potrebbe non considerare più il popup come richiesto dall'utente.
  async function preparaApple() {
    ui.btnApple.disabled = true;
    tentativoApple = null;
    if (!window.AppleID?.auth) {
      mostraErrore('Non riesco a caricare l’accesso con Apple. Se hai un blocco dei contenuti, disattivalo per questa pagina e ricarica.');
      return;
    }
    try {
      const nonce = casuale(32);
      const state = casuale(16);
      const nonceHash = await sha256Hex(nonce);
      window.AppleID.auth.init({
        clientId: APPLE_CLIENT_ID,
        redirectURI: APPLE_REDIRECT_URI,
        state,
        nonce: nonceHash,
        usePopup: true,
        // nessuno scope: non servono né nome né email
      });
      tentativoApple = { nonce, state };
      ui.btnApple.disabled = false;
    } catch {
      mostraErrore('L’accesso con Apple non è disponibile in questo browser.');
    }
  }

  function mostraAccesso() {
    mostraStato('');
    mostraPannello(ui.accesso);
    return preparaApple();
  }

  function suErroreApple(errore) {
    const motivo = errore?.error;
    if (motivo === 'user_trigger_new_signin_flow') return; // un altro clic ha già riavviato l'accesso
    if (motivo === 'popup_closed_by_user') {
      mostraStato('Accesso annullato. Quando vuoi, riprova.');
    } else if (motivo === 'popup_blocked_by_browser') {
      mostraStato('');
      mostraErrore('Il browser ha bloccato la finestra di Apple. Consenti i popup per questo sito e riprova.');
    } else {
      mostraStato('');
      mostraErrore(conCodice('Accesso con Apple non riuscito. Riprova.', errore));
    }
    return preparaApple();
  }

  async function completaAccesso(risposta, tentativo) {
    const autorizzazione = risposta?.authorization;
    if (!autorizzazione?.id_token || autorizzazione.state !== tentativo.state) {
      mostraStato('');
      mostraErrore('Accesso con Apple non riuscito. Riprova.');
      return preparaApple();
    }
    mostraStato('Accesso in corso…');
    // Ad Apple è andato l'hash del nonce; a Supabase va il nonce originale, che lui stesso
    // trasforma in SHA-256 esadecimale e confronta con quello dentro l'id_token.
    const { error } = await supabase.auth.signInWithIdToken({
      provider: 'apple',
      token: autorizzazione.id_token,
      nonce: tentativo.nonce,
    });
    if (error) {
      mostraStato('');
      mostraErrore(
        error.code === 'signup_disabled'
          ? 'Non c’è ancora un account con questo ID Apple. Apri prima l’app DigitalScoreboard sull’iPhone e accedi lì.'
          : conCodice('Accesso non riuscito. Riprova tra poco.', error),
      );
      return preparaApple();
    }
    return caricaRichiesta();
  }

  async function caricaRichiesta() {
    mostraErrore('');
    mostraStato('Sto verificando la richiesta…');
    mostraPannello(null);

    const { data, error } = await supabase.auth.oauth.getAuthorizationDetails(authorizationId);
    if (error || !data) {
      const stato = error?.status;
      if (error?.name === 'AuthSessionMissingError' || stato === 401 || stato === 403) {
        mostraErrore('La sessione non è valida. Accedi di nuovo.');
        return mostraAccesso();
      }
      if (origineNonAutorizzata(error)) {
        interrompi(conCodice(MESSAGGIO_ORIGINE, error));
      } else if (stato === 404 || stato === 400) {
        interrompi('Questa richiesta è scaduta o è già stata usata. Torna all’app e ricomincia il collegamento.');
      } else {
        interrompi(conCodice('Non riesco a leggere la richiesta. Controlla la connessione e ricarica la pagina.', error));
      }
      return;
    }

    // Consenso già dato in passato: Supabase restituisce subito dove tornare.
    if (!('authorization_id' in data)) {
      return tornaAlClient(data.redirect_url, 'Collegamento già autorizzato.');
    }

    // Prima di mostrare i pulsanti: approvare consuma la richiesta, e anche «Rifiuta» porta
    // l'utente all'indirizzo scelto dal client. Se non è ammesso non si fa nulla.
    const ritorno = indirizzoAmmesso(data.redirect_uri);
    if (!ritorno) {
      interrompi(
        'Questa richiesta non è sicura: vuole rimandarti a un indirizzo non consentito (sono ammessi solo https o il tuo computer). Non ho autorizzato nulla: chiudi questa pagina.',
      );
      return;
    }
    origineMostrata = ritorno.origin;

    ui.cliente.textContent = pulisci(data.client?.name, 80) || 'Un’app esterna';
    const email = pulisci(data.user?.email, 120);
    ui.account.textContent = email;
    ui.rigaAccount.hidden = !email;
    ui.destinazione.textContent = ritorno.host;
    ui.btnConsenti.disabled = false;
    ui.btnRifiuta.disabled = false;
    mostraStato('');
    mostraPannello(ui.consenso);
  }

  async function decidi(consenti) {
    ui.btnConsenti.disabled = true;
    ui.btnRifiuta.disabled = true;
    mostraErrore('');
    mostraStato(consenti ? 'Sto autorizzando…' : 'Sto rifiutando…');

    // Di default l'SDK porterebbe da solo il browser all'indirizzo di ritorno: lo facciamo
    // noi, dopo aver controllato l'indirizzo.
    const opzioni = { skipBrowserRedirect: true };
    const { data, error } = consenti
      ? await supabase.auth.oauth.approveAuthorization(authorizationId, opzioni)
      : await supabase.auth.oauth.denyAuthorization(authorizationId, opzioni);

    if (error || !data?.redirect_url) {
      if (origineNonAutorizzata(error)) {
        interrompi(conCodice(MESSAGGIO_ORIGINE, error));
        return;
      }
      if (error?.status === 404 || error?.status === 400) {
        interrompi('Questa richiesta è scaduta o è già stata usata. Torna all’app e ricomincia il collegamento.');
        return;
      }
      mostraStato('');
      mostraErrore(conCodice('Non è andata a buon fine. Riprova.', error));
      ui.btnConsenti.disabled = false;
      ui.btnRifiuta.disabled = false;
      return;
    }
    tornaAlClient(data.redirect_url, consenti ? 'Collegamento autorizzato.' : 'Richiesta rifiutata.', origineMostrata);
  }

  // Si naviga solo verso un indirizzo ammesso e, se l'utente ne ha visto uno, solo verso la
  // stessa origine (schema, host e porta). Senza un indirizzo mostrato (consenso già dato in
  // passato) resta solo il controllo di ammissibilità.
  function tornaAlClient(indirizzo, messaggio, origineAttesa = null) {
    const destinazione = indirizzoAmmesso(indirizzo);
    if (!destinazione) {
      interrompi('L’indirizzo di ritorno non è consentito (sono ammessi solo https o il tuo computer), quindi non ti porto lì. Torna all’app e riprova.');
      return;
    }
    if (origineAttesa !== null && destinazione.origin !== origineAttesa) {
      interrompi('L’indirizzo di ritorno non coincide con quello mostrato, quindi non ti porto lì. Torna all’app e riprova.');
      return;
    }
    mostraErrore('');
    mostraPannello(null);
    mostraStato(`${messaggio} Ti riporto all’app… Se non succede nulla, puoi chiudere questa pagina.`);
    window.location.assign(destinazione.href);
  }

  // I gestori sono collegati qui, non in HTML: la pagina non ha attributi onclick (CSP).
  ui.btnApple.addEventListener('click', () => {
    const tentativo = tentativoApple;
    if (!tentativo) return;
    tentativoApple = null;
    ui.btnApple.disabled = true;
    mostraErrore('');
    mostraStato('Completa l’accesso nella finestra di Apple.');
    // signIn() va chiamato subito, dentro il clic, perché apre un popup.
    let esito;
    try {
      esito = window.AppleID.auth.signIn();
    } catch {
      mostraStato('');
      mostraErrore('L’accesso con Apple non è disponibile in questo browser.');
      preparaApple().catch(guasto); // il pulsante era stato disabilitato: riarmalo per un nuovo tentativo
      return;
    }
    Promise.resolve(esito)
      .then((risposta) => completaAccesso(risposta, tentativo), suErroreApple)
      .catch(guasto);
  });
  ui.btnConsenti.addEventListener('click', () => decidi(true).catch(guasto));
  ui.btnRifiuta.addEventListener('click', () => decidi(false).catch(guasto));

  // Senza sessione (sempre, a ogni apertura: non salviamo nulla) si parte dall'accesso.
  let sessione = null;
  try {
    ({
      data: { session: sessione },
    } = await supabase.auth.getSession());
  } catch {
    sessione = null;
  }
  if (sessione) {
    await caricaRichiesta();
  } else {
    await mostraAccesso();
  }
}

avvia().catch(guasto);
