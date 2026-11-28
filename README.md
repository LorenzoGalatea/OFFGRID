# OFFGRID 7.3 nelle VM Ubuntu

La cartella `release-v7.3` contiene i kit offline amd64 per Ubuntu 22.04,
24.04 e 26.04/26.10. Ogni archivio include una guida in `README.md` e
`README.html`.

Per una prima installazione, estrai il kit adatto alla tua versione di Ubuntu,
avvia `bash install.sh` come utente del desktop e digita `INSTALL` quando
richiesto. L'installer configura e abilita automaticamente l'estensione GNOME
per quell'utente. Se GNOME deve ancora caricarla, esci dalla sessione e accedi
di nuovo prima di aprire OFFGRID.

## Aggiornare un'installazione esistente

Il pacchetto `offgrid_0.1.0+protection7.4_amd64.deb` introduce il blocco
degli aggiornamenti quando **Protected installation removal** è attivo.
Il blocco vale per gli aggiornamenti, le reinstallazioni dirette e i
downgrade del pacchetto OFFGRID tramite `dpkg` o APT. Per passare a un'altra
versione con la protezione attiva, completa la rimozione protetta dalle
impostazioni e reinstalla il pacchetto. Rimane disponibile la procedura di
recupero amministrativo. Un amministratore con accesso root completo può
modificare la configurazione di sistema.

Il blocco entra in vigore dopo l'installazione della versione 7.4.
Se parti dalla 7.3, puoi usare la stessa procedura qui sotto con il pacchetto
della 7.4 per installare il controllo e conservare lo stato della protezione.

1. Fai uno snapshot della VM e chiudi la finestra di OFFGRID.
2. Apri un terminale nella cartella in cui hai scaricato il kit per la tua
   versione di Ubuntu.
   Controlla che OFFGRID sia installato come pacchetto Debian:

   ```sh
   dpkg-query -W -f='${Status} ${Version}\n' offgrid
   ```

   Prosegui se lo stato contiene `ok installed`. Dopo un tentativo di
   rimozione rifiutato, lo stato può essere `deinstall ok installed`. Per
   un'installazione manuale, verifica prima come era stata configurata.
   Se una rimozione è in corso, completala o annullala prima di aggiornare.
3. Estrai il kit e installa il pacchetto v7.3. L'esempio usa Ubuntu 22.04.

   ```sh
   tar -xzf OFFGRID-VM-Ubuntu22-amd64-v7.3.tar.gz
   cd OFFGRID-VM-Ubuntu22-amd64-v7.3
   sha256sum -c SHA256SUMS &&
     sudo dpkg --install app/offgrid_0.1.0+protection7.3_amd64.deb &&
     bash foreground/install-extension.sh --update
   ```

   Questo è un aggiornamento diretto. `install.sh` serve per la prima
   installazione. Il pacchetto conserva le regole, il vault cifrato e i timer.
   Se `dpkg` segnala un errore, conserva il messaggio per la diagnosi.
4. Se l'installer dell'estensione lo richiede, esci dalla sessione Ubuntu e
   accedi di nuovo. Apri OFFGRID dal menu.

Per disinstallare con **Protected installation removal** disattivato, puoi
usare `sudo apt remove offgrid`. Se una versione precedente restituiva un
errore con il timer disattivato, installa il pacchetto 7.3 e riprova.

## Risolvere «Foreground tracking unavailable»

Su Ubuntu 24.04 il kit include l'estensione per GNOME 46. L'avviso indica
che OFFGRID non sta ricevendo i dati sulla finestra in primo piano e che
il conteggio del tempo è in pausa.

Apri un terminale dal desktop con lo stesso utente che usa OFFGRID ed
esegui senza `sudo`:

```sh
gnome-extensions enable offgrid-foreground@offgrid.local
gnome-extensions info offgrid-foreground@offgrid.local
```

Se GNOME non trova l'estensione, dalla cartella del kit esegui
`bash foreground/install-extension.sh --update`. Se richiesto, esci dalla
sessione Ubuntu e accedi di nuovo. Riapri OFFGRID.

Se l'avviso rimane, controlla l'interruttore globale delle estensioni e
i messaggi di GNOME Shell:

```sh
gsettings get org.gnome.shell disable-user-extensions
journalctl --user -b -o cat /usr/bin/gnome-shell | grep -i -A 3 offgrid | tail -30
```

Se il primo comando restituisce `true`, apri **Estensioni** dal menu di
Ubuntu e riattiva l'interruttore generale. Se l'avviso rimane, raccogli
l'output di `gnome-extensions info` e del registro per la diagnosi.
