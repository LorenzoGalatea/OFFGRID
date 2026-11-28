# Adattatore processi Linux

Il catalogo legge le voci `.desktop` XDG, native e quelle esportate da Snap e Flatpak. Non esegue la chiave `Exec`: ne interpreta soltanto il programma per attribuire i processi. Il tempo va contato una volta per app in esecuzione, anche quando ha più processi. Il chiamante decide quote, pause e tempi; questa libreria non prende decisioni di policy.

`applications()` restituisce `Application { id, name, executable, supported, reason }`. Gli ID sono `app:<desktop-id>`; executable è un percorso canonico per programmi nativi, `snap:<instance>` o `flatpak:<application-id>`. Le voci nascoste o non applicative non vengono mostrate. Le voci visibili non supportate rimangono nel catalogo con un motivo. Script, interpreti condivisi e PWA non riconoscibili separatamente non vengono associati per tentativi a nomi di processo: ciò eviterebbe falsi blocchi di altre applicazioni. L'eccezione Chrome identifica il binario ELF accanto al launcher ufficiale.

`observe(&[Application])` legge `/proc` e restituisce `RunningApp { id, processes }`, con identità contenenti PID, UID, percorso dell'eseguibile e tempo di avvio. Non raccoglie argomenti o cronologia per il frontend. Per Snap riconosce eseguibili nel mount dell'istanza; per Flatpak verifica l'ID in `.flatpak-info` nel root del processo. Le prove effettive sui formati installati devono essere riportate dal servizio: un catalogo supportato non prova da solo il successo di una terminazione.

`terminate(&ProcessIdentity)` apre un pidfd, rilegge UID/eseguibile/avvio e invia **SIGTERM** solo se l'identità corrisponde. Non usa SIGKILL e non ripiega su `kill(pid)` in caso di pidfd non disponibile. Shell, desktop, terminali di recupero, file manager e componenti di OFFGRID sono esclusi. Un programma può ignorare SIGTERM o ripartire e l'utente può arrestare il servizio: non è una protezione assoluta. La chiusura di un programma può perdere dati non salvati.

La sintassi Exec segue la [Desktop Entry Specification](https://specifications.freedesktop.org/desktop-entry/latest/exec-variables.html). I pidfd impediscono di inviare segnali a un PID riciclato dopo l'apertura del descrittore: [Linux pidfd_send_signal](https://man7.org/linux/man-pages/man2/pidfd_send_signal.2.html).

## Verifiche

Test unitari: parser Exec e `.desktop`, formati Snap/Flatpak, esclusioni dei componenti critici, `/proc/stat`, differenza fra nome e percorso dell'eseguibile. Il test di integrazione `process_enforcement.rs` copia `/bin/sleep` in una directory privata, avvia due processi di prova, verifica il raggruppamento, rifiuta un'identità con avvio alterato e termina soltanto quei processi con SIGTERM. Non segnala alcuna applicazione personale.

Verificato nell'ambiente Ubuntu 22.04.5, kernel 5.15.0-198-generic, sessione dichiarata GNOME Wayland: test su processi di prova nativi superato. Su questa macchina il catalogo contiene i launcher Snap di Telegram/Firefox e il launcher nativo Chrome; la loro identificazione è implementata, ma non sono stati terminati programmi personali per provarla. Filtro siti, SafeSearch e protezione della disinstallazione non sono implementati da questa libreria.
