# PoC DevSecOps su Windows, passo per passo

Obiettivo: da un Windows appena installato a `./demo.sh demo` che esce con `0`, senza indovinare
comandi e senza passi non documentati. Ogni blocco si copia e si incolla così com'è.

Tempo realistico: **30–45 minuti**, di cui 15–20 di download.

---

## 0. Perché serve WSL2 (e non PowerShell)

`demo.sh` è uno script Bash e il laboratorio usa path POSIX, `chmod`, pipe e `set -euo pipefail`.
In PowerShell nativo non gira, e riscriverlo produrrebbe un secondo laboratorio da mantenere e da
verificare — cioè una PoC diversa da quella misurata.

La strada supportata è **WSL2 + Docker Desktop**: Docker gira nella VM Linux, i comandi girano in
Ubuntu, il browser su Windows vede `localhost:8082`. È la stessa cosa che fa un collega su Linux, con
un passaggio in più all'inizio.

---

## 1. Requisiti

| Voce | Minimo | Consigliato |
|---|---|---|
| Windows | 10 build 2004+ (o 11) | Windows 11 |
| Virtualizzazione | abilitata nel BIOS | come a sinistra |
| vCPU | 8 | 8+ |
| RAM | 16 GB | 24–32 GB |
| Disco libero | 40 GB | 60 GB |
| Rete | Internet al primo avvio | banda decente: ~3 GB di download |

Verifica della virtualizzazione, in PowerShell normale:

```powershell
Get-ComputerInfo -Property "HyperV*,CsSystemType" | Format-List
```

`HyperVRequirementVirtualizationFirmwareEnabled : True` è ciò che conta. Se è `False`, va abilitata
la virtualizzazione (VT-x/AMD-V) nel BIOS prima di proseguire: senza, WSL2 non parte.

---

## 2. Installare WSL2 e Ubuntu

In **PowerShell come amministratore**:

```powershell
wsl --install -d Ubuntu
```

Riavvia quando richiesto. Al primo avvio di Ubuntu (menù Start → "Ubuntu") ti chiede un nome utente e
una password **di Ubuntu**, scollegati dall'account Windows: servono solo per `sudo` lì dentro.
Prendi nota della password, non è recuperabile.

Verifica, sempre in PowerShell:

```powershell
wsl -l -v
```

Deve comparire `Ubuntu    Running    2`. Se la colonna VERSION dice `1`, converti:

```powershell
wsl --set-version Ubuntu 2
```

---

## 3. Docker Desktop

```powershell
winget install --id Docker.DockerDesktop -e --accept-source-agreements
```

Poi aprilo una volta (menù Start → Docker Desktop) e attendi che l'icona in tray dica *Engine running*.

**Due impostazioni da fare subito**, altrimenti tutti i comandi successivi falliscono con
`Cannot connect to the Docker daemon`:

1. *Settings → Resources → WSL Integration* → attiva **Enable integration with my default WSL distro**
   e lo switch su **Ubuntu** → *Apply & Restart*.
2. *Settings → Resources → Advanced* → **Memory limit** almeno `12 GB` (con 16 GB totali) o `16 GB`
   (con 24–32 GB). Con 4 GB ZAP e DefectDojo si contendono la RAM e `up` va in timeout.

La memoria si può anche fissare in modo persistente da PowerShell, nel file `%UserProfile%\.wslconfig`:

```powershell
@"
[wsl2]
memory=16GB
processors=8
swap=8GB
"@ | Set-Content -Encoding ASCII "$env:UserProfile\.wslconfig"
wsl --shutdown
```

(Dopo `wsl --shutdown` riapri Ubuntu e verifica che Docker Desktop sia di nuovo *running*.)

### Verifica che Docker funzioni *dentro* WSL

Apri Ubuntu e incolla:

```bash
docker info --format '{{.ServerVersion}} / {{.OperatingSystem}}'
docker compose version
```

Atteso: una versione del server e `Docker Compose version v2.24.4` o superiore. Se il compose è più
vecchio, aggiorna Docker Desktop: il `compose.yaml` del laboratorio usa `!override`, che sotto 2.24.4
è un errore di parsing, non un avviso.

---

## 4. Prerequisiti in Ubuntu

```bash
sudo apt update && sudo apt install -y git curl unzip python3
git config --global core.autocrlf input
```

`core.autocrlf input` è la riga che evita l'errore numero uno di questa guida: un file `.sh` scaricato
con fine riga Windows non è eseguibile e Bash risponde `bad interpreter: No such file or directory`
oppure mostra `^M` alla fine di ogni riga.

---

## 5. Ottenere il laboratorio

**Clona dentro il filesystem Linux (`~`), non in `/mnt/c`.** Non è pedanteria: su `/mnt/c` ogni
`stat` passa per il driver 9p, e con DefectDojo, ZAP e Trivy in gioco le scansioni rallentano di
diverse volte, oltre al problema dei permessi.

Il repo è **privato**, quindi un `git clone` anonimo fallisce: prima autenticati. Dentro Ubuntu:

```bash
sudo apt install -y gh
gh auth login --web --git-protocol https    # device code: apri il link, incolla il codice
gh repo clone Cris92/devsecops-local
cd devsecops-local
chmod +x demo.sh scripts/*.sh
```

`gh auth login --web` non richiede di creare token a mano: stampa un codice usa-e-getta, apri
`https://github.com/login/device` nel browser di Windows, incolli e autorizzi. Il token resta nel
keyring di Ubuntu, non nella history.

Se preferisci evitare l'autenticazione del tutto, rendi il repo pubblico una volta (da Windows, con
`gh` installato, oppure dalla pagina del repo) — `gh repo edit Cris92/devsecops-local --visibility public`
— e usa il clone HTTPS normale. È una PoC di laboratorio con segreti finti, ma resta materiale
aziendale: la scelta è tua, non un default.

Se hai ricevuto lo zip invece del repo:

```bash
cd ~ && unzip /mnt/c/Users/<tuo-utente>/Downloads/devsecops-local.zip && cd devsecops-local
chmod +x demo.sh scripts/*.sh
```

Controlla di essere nel posto giusto:

```bash
ls demo.sh compose.yaml config/policy.json
```

---

## 6. Primo avvio del control plane

```bash
./demo.sh up
```

Cosa succede, in ordine (e perché ci mette quei minuti):

1. crea `.env` con segreti casuali, `0600`, fuori da Git;
2. `docker compose pull` di Trivy Server e Dependency-Track 5.2.1;
3. `git clone` del Compose ufficiale DefectDojo 3.6.1 in `.local/dojo` (serve la versione esatta:
   l'immagine `3.6.1` è quella verificata);
4. migrazioni del database DefectDojo — è la fase più lenta e la più silenziosa;
5. build dell'immagine runner con Semgrep, Gitleaks, Checkov, Syft, Trivy;
6. `docker pull` di ZAP;
7. attesa degli endpoint: `Trivy ready`, `Dependency-Track ready`, `DefectDojo ready`.

Misurato su 8 vCPU / 24 GB con cache Docker fredda: **174 s**. Su un portatile con 4 vCPU e Defender
attivo può arrivare a 8–10 minuti la prima volta. Le volte successive i volumi sono caldi: 5–10 s.

Se un endpoint non risponde entro il timeout, `up` esce con `2` e ti dice quale: `./demo.sh logs` per
vedere i log dei tre servizi.

---

## 7. Generare le API key (una tantum)

```bash
./demo.sh keys --auto
```

Nessun clic e nessuna password stampata a video: crea il token DRF dell'utente `admin` di DefectDojo,
cambia la password forzata di Dependency-Track, crea il team `CI Runner` con i permessi necessari e ne
genera la API key. È idempotente: se una key esistente funziona, la riusa.

Se ti serve la password admin di Dependency-Track per la UI:

```bash
./demo.sh password
```

Le credenziali restano in `.env` (git-ignored, `0600`). Non incollarle in chat, in un ticket o in un
commit.

---

## 8. Popolare la cache di arricchimento

```bash
./demo.sh feeds
```

Sincronizza CWE, EPSS e CISA KEV in locale. Serve perché i finding pubblicati su DefectDojo abbiano
Impact, EPSS e KEV reali invece di campi vuoti. È una tantum (poi periodica): se la salti, la demo
funziona lo stesso ma i finding sono più poveri.

---

## 9. La dimostrazione

```bash
./demo.sh good     # atteso: exit 0
./demo.sh bad      # atteso: exit 1
```

`1` qui **è il risultato corretto**: significa che il gate ha bloccato. `0` sul profilo BAD sarebbe il
bug. `2` invece è un errore operativo (scanner fallito, report mancante, servizio irraggiungibile) e va
investigato: non è mai "nessuna vulnerabilità".

Il comando che chiude la PoC, entrambi i profili più i test di accettazione:

```bash
./demo.sh demo
echo "exit=$?"     # 0 = PoC pronta
```

Cosa guardare mentre gira (lascia la finestra Ubuntu aperta, apri il browser su Windows):

| URL | Cosa |
|---|---|
| http://localhost:8082 | DefectDojo: Products → `DevSecOps PoC GOOD` / `BAD`, engagement `Local demonstration` |
| http://localhost:8081 | Dependency-Track: Projects, i due SBOM, CVE asincrone |
| http://localhost:4954/healthz | Trivy Server: `{"health":"ok"}` |

I finding su DefectDojo hanno Mitigation, Impact e References valorizzati: è il punto della PoC, non
un dettaglio estetico. `reports/` contiene i report originali di ogni scanner, `gate.json` l'esito con
le prove, `publish.json` i conteggi per scanner.

---

## 10. Spegnere, riaccendere, ripartire da zero

```bash
./demo.sh down              # ferma i container, conserva i volumi e i dati
./demo.sh status            # stato servizi + età del database CVE
./demo.sh up                # riaccende in ~10 s
```

Ripartenza pulita — cancella anche i dati, DefectDojo riparte vuoto. `./demo.sh down` di proposito
**non** tocca i volumi (è la differenza fra "spengo" e "butto via settimane di finding"), quindi il
reset dei volumi è esplicito:

```bash
./demo.sh down
docker volume ls --format '{{.Name}}' | grep '^devsecops-local' | xargs -r docker volume rm
rm -rf .local reports backups     # .local contiene il clone di DefectDojo
./demo.sh up
```

Su Windows, Docker Desktop va lasciato in esecuzione mentre lavori. Se lo chiudi, `docker` dentro
Ubuntu smette di rispondere: è normale, non è un guasto.

---

## 11. Se qualcosa non va

| Sintomo | Causa | Rimedio |
|---|---|---|
| `bad interpreter: /usr/bin/env bash^M` o `^M: command not found` | file `.sh` con fine riga Windows | `git config --global core.autocrlf input`, poi `sed -i 's/\r$//' demo.sh scripts/*.sh`, oppure riclona dentro `~` |
| `Cannot connect to the Docker daemon` in Ubuntu | Docker Desktop spento o WSL integration disattivata | avvia Docker Desktop; Settings → Resources → WSL Integration → Ubuntu |
| `docker: command not found` in Ubuntu | idem, oppure Ubuntu non è la distro integrata | `wsl -l -v`, poi riattiva l'integrazione per quella distro |
| `services.nginx.ports must be a list` / errore su `!override` | Docker Compose < 2.24.4 | aggiorna Docker Desktop (`winget upgrade Docker.DockerDesktop`) |
| `up` si ferma su `Dependency-Track unavailable` | RAM assegnata a WSL troppo bassa | alza il limite a 12–16 GB, `wsl --shutdown`, riapri e `./demo.sh up` |
| `bind: address already in use` su 4954/8080/8081/8082 | porta occupata da altro processo o riservata da Hyper-V | `netsh interface ipv4 show excludedportrange protocol=tcp` in PowerShell admin; se la porta cade in un intervallo riservato, chiudi l'app che la occupa o cambia il mapping in `compose.yaml` |
| Download fermo al primo pull | VPN aziendale o proxy | configura il proxy in Docker Desktop (Settings → Resources → Proxies) o esegui senza VPN |
| `Permission denied` su `./demo.sh` | bit di esecuzione perso (zip o copia da Windows) | `chmod +x demo.sh scripts/*.sh` |
| Scan lentissime, `docker exec` che sembra bloccarsi | repo su `/mnt/c` | sposta il progetto in `~` e rilancia |
| DefectDojo risponde ma la UI è vuota | migrazioni ancora in corso al primo avvio | attendi 2–3 min, `./demo.sh logs` |

Il controllo che dice se la configurazione è ancora quella verificata (pin degli scanner, hash dei
file in `config/`, regole Semgrep che scattano davvero):

```bash
./demo.sh doctor
```

---

## 12. Criteri di accettazione

La PoC è "pronta" quando, su Windows, hai questo output:

```bash
./demo.sh doctor      # pin e integrità ok (l'unico warn ammesso è il tag mobile di ZAP)
./demo.sh demo        # exit 0
```

e, aprendo http://localhost:8082, vedi due prodotti (`GOOD`, `BAD`) con i test SAST, Secrets, IaC,
Binary, SCA e DAST, e i finding con Mitigation compilata.

---

---

---

## 13. Note di sicurezza

- Il profilo BAD non va eseguito: il sorgente è solo analizzato, il binario solo ispezionato, e ZAP
  scansiona soltanto il server HTTP della fixture su una rete Docker `--internal`, senza porte
  pubblicate verso l'host.
- Tutte le porte esposte sono su `127.0.0.1`. Non pubblicare `8080`/`8081`/`8082` su `0.0.0.0` per
  "far vedere la demo a un collega": usa un tunnel, non un binding pubblico.
- `.env`, `reports/`, `backups/`, `.local/` sono fuori da Git e non devono entrare in un commit, in uno
  screenshot o in un ticket.
- Non usare dati o credenziali reali: il laboratorio è deliberatamente pieno di segreti finti e
  dipendenze vulnerabili.

---

## Appendice A — sequenza completa, un solo blocco

Da PowerShell amministratore, una volta sola:

```powershell
wsl --install -d Ubuntu
# riavvia, poi apri "Ubuntu" dal menu Start e crea utente/password
winget install --id Docker.DockerDesktop -e --accept-source-agreements
# apri Docker Desktop: Engine running, WSL Integration su Ubuntu, Memory 12-16 GB
```

Poi, in Ubuntu (WSL), tutto di fila:

```bash
sudo apt update && sudo apt install -y git curl unzip python3 gh
git config --global core.autocrlf input
gh auth login --web --git-protocol https
cd ~ && gh repo clone Cris92/devsecops-local && cd devsecops-local
chmod +x demo.sh scripts/*.sh
./demo.sh up
./demo.sh keys --auto
./demo.sh feeds
./demo.sh doctor
./demo.sh demo
echo "exit=$?"
```

Se l'ultimo `echo` stampa `exit=0`, la PoC è pronta: apri http://localhost:8082 e cerca i prodotti
`DevSecOps PoC GOOD` e `DevSecOps PoC BAD`.
