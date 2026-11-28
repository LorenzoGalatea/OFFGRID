import { useEffect, useRef, useState } from "react";
import DelayInput from "./DelayInput";
import { requestService, requestPasswordKeyring, type PasswordEntry, type Snapshot } from "./api";

type Props = {snapshot:Snapshot; unavailable:boolean; onSnapshot:(snapshot:Snapshot)=>void; unlock:React.ReactNode};

export default function PasswordHandler({snapshot,unavailable,onSnapshot,unlock}:Props) {
  const [manual,setManual]=useState(false);
  const automatic=!!snapshot.password_keyring_id||(!snapshot.passwords_stored&&!manual);
  const [master,setMaster]=useState("");
  const [confirmation,setConfirmation]=useState("");
  const [text,setText]=useState("");
  const [visible,setVisible]=useState(true);
  const [opened,setOpened]=useState(false);
  const loadedEntries=useRef<PasswordEntry[]>([]);
  const [delay,setDelay]=useState<number|null>(snapshot.policy.password_handler.unlock_delay_minutes);
  const [busy,setBusy]=useState(false), [error,setError]=useState("");
  const mounted=useRef(true),secretEpoch=useRef(0);
  useEffect(()=>{mounted.current=true;return()=>{mounted.current=false;};},[]);
  const locked=snapshot.policy.password_handler.enabled;
  const disabled=unavailable||busy||!snapshot.password_handler_available;
  const editable=!snapshot.passwords_stored||opened;

  function clear(){
    ++secretEpoch.current;setMaster("");setConfirmation("");setText("");
    setOpened(false);setVisible(true);loadedEntries.current=[];
  }
  useEffect(()=>{if(locked||unavailable)clear();},[locked,unavailable]);
  useEffect(()=>{
    const hide=()=>clear();
    const visibility=()=>{if(document.hidden)hide();};
    window.addEventListener("blur",hide);document.addEventListener("visibilitychange",visibility);
    return()=>{window.removeEventListener("blur",hide);document.removeEventListener("visibilitychange",visibility);};
  },[]);
  useEffect(()=>{
    if(!visible||!text)return;
    const timer=setTimeout(()=>setVisible(false),30000);
    return()=>clearTimeout(timer);
  },[visible,text]);

  function entriesFromList():PasswordEntry[] {
    const lines=text.split(/\r?\n/).filter(line=>line.length>0);
    if(!lines.length||lines.length>100||lines.some(line=>[...line].length>4096)) {
      throw new Error("Enter 1 to 100 passwords, one per line, with up to 4096 characters each.");
    }
    return lines.map((password,index)=>({
      title:loadedEntries.current[index]?.password===password?loadedEntries.current[index].title:`Password ${index+1}`,
      password,
    }));
  }
  async function perform(action:"store"|"read"|"adopt") {
    if(disabled)return;
    setError("");
    if((!automatic||action==="adopt")&&(master.length<12||master.length>1024)){
      setError("Use a master passphrase of 12 to 1024 characters.");return;
    }
    let entries:PasswordEntry[]=[];
    if(action==="store"){
      if(!editable)return;
      if(!automatic&&!snapshot.passwords_stored&&master!==confirmation){setError("Confirm the master passphrase before saving.");return;}
      try{entries=entriesFromList();}catch(e){setError(e instanceof Error?e.message:String(e));return;}
    }
    if(action!=="read"&&!delay){setError("Choose a valid time before unlock for the whole list.");return;}
    const generation=secretEpoch.current;
    setBusy(true);
    try {
      const next=action==="adopt"?await requestPasswordKeyring({action:"adopt",master_password:master}):automatic?await requestPasswordKeyring(action==="read"?{action:"read"}:{action:"store",entries,unlock_delay_minutes:delay!}):await requestService(action==="read"?{action:"read_passwords",master_password:master}:{action:"store_passwords",master_password:master,entries,unlock_delay_minutes:delay!});
      if(!mounted.current)return;
      if(action==="read"){
        if(generation===secretEpoch.current){
          const entries=next.revealed_passwords;
          if(!entries?.length||entries.some(entry=>/[\r\n]/.test(entry.password))){
            throw new Error("This vault cannot be represented as one password per line. Its contents have not been changed.");
          }
          loadedEntries.current=entries;
          setText(entries.map(entry=>entry.password).join("\n"));setOpened(true);setVisible(true);
        }
        setMaster("");setConfirmation("");
      }else clear();
      const {revealed_passwords:_,...safe}=next;
      onSnapshot(safe);
    }catch(e){
      if(!mounted.current)return;
      setError(e instanceof Error?e.message:String(e));setMaster("");setConfirmation("");setVisible(false);
    }finally{setBusy(false);}
  }
  return <section className="panel password-handler"><h2>Encrypted passwords</h2>
    <p className="help-copy">One encrypted password list with a shared unlock delay. The encrypted Linux Login keyring can manage the key for you. It may ask for your login password if locked; there is no plaintext file fallback.</p>
    {!automatic&&<p className="master-backup-warning"><strong>Save your MASTER passphrase somewhere safe, outside OFFGRID. Without Linux keyring, losing it means you cannot recover your passwords.</strong></p>}
    {!snapshot.password_handler_available&&<p role="status">Update and restart the local service to use Password handler.</p>}
    {error&&<p role="alert" className="message error">{error}</p>}
    {locked?<><p>Passwords locked. Request an unlock and wait before opening the list.</p>{unlock}</>:<>
      <div className="stacked-fields">
        {!snapshot.passwords_stored&&<label className="check-row"><input type="checkbox" checked={manual} disabled={disabled} onChange={e=>{clear();setManual(e.target.checked);}}/>Use a separate master passphrase</label>}
        {!automatic&&<label>Master passphrase<input className="master-input" type="password" autoComplete="off" maxLength={1024} value={master} disabled={disabled} onChange={e=>setMaster(e.target.value)}/></label>}
        {!automatic&&!snapshot.passwords_stored&&<label>Confirm master passphrase<input className="master-input" type="password" autoComplete="off" maxLength={1024} value={confirmation} disabled={disabled} onChange={e=>setConfirmation(e.target.value)}/></label>}
        {snapshot.passwords_stored&&!snapshot.password_keyring_id&&!opened&&<button className="button secondary" disabled={disabled} onClick={()=>void perform("adopt")}>Connect list to Linux keyring</button>}
        {snapshot.passwords_stored&&!opened&&<button className="button secondary password-open" disabled={disabled} onClick={()=>void perform("read")}>Open password list</button>}
        <label>Passwords<textarea className="password-list" rows={7} disabled={disabled} readOnly={!editable||!visible} value={visible?text:text.replace(/[^\r\n]/gu,"•")} autoComplete="off" autoCorrect="off" autoCapitalize="off" spellCheck={false} placeholder={editable?"One password per line":"Open the saved list to edit"} onChange={e=>setText(e.target.value)} aria-describedby="password-list-help"/></label>
        <small id="password-list-help">One password per line. Up to 100 passwords. Spaces are preserved. The list hides after 30 seconds; leaving this window clears the editor.</small>
        {text&&<button className="text-button password-visibility" disabled={disabled} onClick={()=>setVisible(value=>!value)}>{visible?"Hide list":"Show list to edit"}</button>}
        <DelayInput value={delay} disabled={disabled} onChange={setDelay}/>
      </div>
      <div className="rule-actions"><button className="button" disabled={disabled||!delay||!editable} onClick={()=>void perform("store")}>Save and lock</button></div>
      {snapshot.passwords_stored&&<p className="help-copy">Open the saved list before editing. Save and lock encrypts the entire updated list. Back up both the encrypted vault and its keyring; losing the key prevents recovery.</p>}
    </>}
  </section>;
}
