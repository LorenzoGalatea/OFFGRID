import { useEffect, useRef, useState } from 'react';
import { invoke, isTauri } from '@tauri-apps/api/core';
import { z } from 'zod';
import { formatDuration } from './api';
import DelayInput from './DelayInput';

const stateSchema = z.object({
 installed:z.boolean().default(true), installed_protection_complete:z.boolean().default(false),
 protection_enabled:z.boolean().optional(), phase:z.string(), remaining_seconds:z.number().nonnegative(),
 request_id:z.string().nullable().optional(), message:z.string().optional(),
 delay_minutes:z.number().int().min(1).max(1440).nullable().optional(),
});
type State=z.infer<typeof stateSchema>;
export default function RemovalProtection(){
 const statusFlight=useRef<Promise<void>|null>(null),actionFlight=useRef(false);
 const [state,setState]=useState<State|null>(null),[statusError,setStatusError]=useState(''),[actionError,setActionError]=useState(''),[busy,setBusy]=useState(false);
 const [delay,setDelay]=useState<number|null>(null),[consent,setConsent]=useState(false);
 const error=actionError||statusError;
 async function load(action:string,requestId?:string,activation?:{delay_minutes:number;consent:boolean}){
  if(!isTauri())throw new Error('Delayed removal protection is available in the installed desktop app.');
  const raw=await invoke('offgrid_removal_request',{request:{action,...(requestId?{request_id:requestId}:{}),...activation}});
  const response=z.object({ok:z.boolean(),data:stateSchema.optional(),error:z.string().optional()}).parse(raw);
  if(!response.ok||!response.data)throw new Error(response.error||'Removal authority response is unavailable.');
  setState(response.data);setStatusError('');
 }
 async function request(action:string,requestId?:string,activation?:{delay_minutes:number;consent:boolean}){
  if(action==='status'){
   if(statusFlight.current||actionFlight.current)return;
   const read=load(action).catch(e=>setStatusError(e instanceof Error?e.message:String(e)));
   statusFlight.current=read;
   try{await read;}finally{if(statusFlight.current===read)statusFlight.current=null;}
   return;
  }
  if(actionFlight.current)return;
  actionFlight.current=true;setBusy(true);setActionError('');
  try{
   // Complete the current read, then execute the user's action exactly once.
   // Polling never disables editing and cannot silently consume a click.
   await statusFlight.current;
   await load(action,requestId,activation);
  }catch(e){setActionError(e instanceof Error?e.message:String(e));}
  finally{actionFlight.current=false;setBusy(false);}
 }
 const waiting=state?.phase==='waiting';
 useEffect(()=>{void request('status');},[]);
 useEffect(()=>{const timer=setInterval(()=>void request('status'),waiting?1000:2000);return()=>clearInterval(timer);},[waiting]);
 const ready=!!state?.installed&&state.installed_protection_complete;
 const enabled=state?.protection_enabled??(state?.phase!=='unprotected');
 const hasCountdown=ready&&enabled&&!!state.request_id&&['waiting','eligible','authorized'].includes(state.phase);
 return <section className="panel"><h2>Protected installation removal</h2>
  <p>{statusError?'Removal protection status is unavailable. Do not assume that protection is inactive.':!state?'Checking removal protection status…':!state.installed?'The system removal component is not installed. Install the updated OFFGRID package to use this setting.':!ready?'The removal component is unavailable or its deployment is incomplete. Refresh the status or install the updated package.':enabled?'Delayed removal protection is active. Updates require completing the protected removal first.':'Delayed removal is off. You can update or uninstall immediately, or enable a delay below.'}</p>
  {state&&<p>Status: {state.phase}{hasCountdown?` · Remaining: ${formatDuration(state.remaining_seconds)}`:''}</p>}
  {state?.message&&state.phase!=='unprotected'&&<p className="help-copy">{state.message}</p>}
  {error&&<p role="alert">{error}</p>}
  {ready&&!enabled&&state.phase==='unprotected'&&<div>
   <DelayInput label="Removal delay" value={delay} disabled={busy} onChange={setDelay}/>
   <label className="toggle-label"><input type="checkbox" checked={consent} disabled={busy} onChange={e=>setConsent(e.target.checked)}/>I choose to require this delay before uninstalling OFFGRID and to block updates while protection is active.</label>
   <p className="help-copy">Restarting restores the full chosen delay. Powered-off time does not count; suspend counts. Administrator recovery remains available.</p>
   <p className="help-copy" id="removal-activation-help">{!consent||delay===null?'Choose a duration from 1 minute to 24 hours and tick the consent box to enable protection.':'Administrator authentication will be requested when you enable protection.'}</p>
   <button className="button" aria-describedby="removal-activation-help" disabled={busy||!consent||delay===null||delay<1||delay>1440} onClick={()=>{if(delay!==null)void request('activate_protection',undefined,{delay_minutes:delay,consent});}}>{busy?'Enabling protection…':'Enable delayed removal protection'}</button>
  </div>}
  {enabled&&state?.delay_minutes&&<p className="help-copy">Saved removal delay: {Math.floor(state.delay_minutes/60)} hours {state.delay_minutes%60} minutes. It cannot be shortened while protection is active.</p>}
  {ready&&state.phase==='authorized'&&<div className="help-copy"><p>Authorization is valid for five minutes. An administrator can now prepare removal.</p><code>sudo /usr/libexec/offgrid/removal-coordinator prepare</code><p>Then remove the package with <code>sudo apt remove offgrid</code>. Policy and encrypted passwords are retained.</p></div>}
  {ready&&['preparing','removal_prepared','removing','recovery_required'].includes(state.phase)&&<p className="help-copy">Removal is controlled by the system coordinator. Use its documented rollback or administrator recovery if interrupted.</p>}
  {ready&&enabled&&state.phase==='protected'&&<div className="rule-actions"><button className="button" disabled={busy} onClick={()=>void request('request_removal')}>Request removal</button></div>}
  {hasCountdown&&<div className="rule-actions">
   <button className="button" disabled={busy||state.remaining_seconds>0||state.phase!=='eligible'} onClick={()=>void request('confirm',state.request_id!)}>Confirm removal authorization</button>
   <button className="button secondary" disabled={busy} onClick={()=>void request('restart_countdown',state.request_id!)}>Restart full countdown</button>
  </div>}
 </section>;
}
