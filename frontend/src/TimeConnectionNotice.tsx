import { useEffect, useRef, useState } from "react";

export default function TimeConnectionNotice({required}:{required:boolean}) {
  const [dismissed,setDismissed]=useState(false);
  const dialog=useRef<HTMLDivElement>(null);
  const button=useRef<HTMLButtonElement>(null);
  const visible=required&&!dismissed;
  useEffect(()=>{if(!required)setDismissed(false);},[required]);
  useEffect(()=>{
    if(!visible)return;
    const previous=document.activeElement;
    dialog.current?.focus();
    return()=>{if(previous instanceof HTMLElement)previous.focus();};
  },[visible]);
  if(!required)return null;
  return <>
    <p className="message error" role="status">Internet time is not verified. Evening Break restricts supported apps until time is verified or you complete an unlock. Wi-Fi and network settings remain available.</p>
    {visible&&<div className="connection-dialog-backdrop"><div className="panel connection-dialog" role="alertdialog" aria-modal="true" aria-labelledby="time-connection-title" aria-describedby="time-connection-message" tabIndex={-1} ref={dialog} onKeyDown={event=>{
      if(event.key==="Escape"){setDismissed(true);event.preventDefault();}
      if(event.key==="Tab"){button.current?.focus();event.preventDefault();}
    }}>
      <h2 id="time-connection-title">Internet connection required</h2>
      <p id="time-connection-message">OFFGRID needs an Internet connection to verify the time. Connect using your system Wi-Fi or network settings: they remain available. Evening Break restricts supported apps until verification succeeds.</p>
      <p className="help-copy">Unlock countdowns continue independently of the OS date and clock. Closing this notice does not remove the restriction.</p>
      <button ref={button} className="button" onClick={()=>setDismissed(true)}>Got it</button>
    </div></div>}
  </>;
}
