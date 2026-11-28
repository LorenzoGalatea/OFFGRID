import { useCallback, useEffect, useRef, useState } from "react";
import { names, formatDuration, requestService, policySchema, type Policy, type Request, type Scope, type Snapshot } from "./api";
import DelayInput from "./DelayInput";
import RemovalProtection from "./RemovalProtection";
import Workstation from "./Workstation";
import PasswordHandler from "./PasswordHandler";
import TimeConnectionNotice from "./TimeConnectionNotice";

type Page = "overview" | "limits" | "workstation" | "web" | "passwords" | "settings";
const pages: {id: Page; label: string; symbol: string}[] = [
  {id:"overview",label:"Overview",symbol:"◫"}, {id:"limits",label:"Time & breaks",symbol:"◷"},
  {id:"workstation",label:"Workstation",symbol:"▣"},
  {id:"web",label:"Web filter",symbol:"◎"}, {id:"passwords",label:"Password handler",symbol:"⚿"}, {id:"settings",label:"Settings",symbol:"⚙"}
];
const time = (value: number) => `${String(Math.floor(value / 60)).padStart(2,"0")}:${String(value % 60).padStart(2,"0")}`;
const minute = (value: string) => { const [h,m] = value.split(":").map(Number); return h*60+m; };

export default function App() {
  const [page,setPage] = useState<Page>("overview");
  const [snapshot,setSnapshot] = useState<Snapshot|null>(null);
  const [draft,setDraft] = useState<Policy|null>(null);
  const [online,setOnline] = useState(false);
  const [connectionError,setConnectionError] = useState("");
  const [operationError,setOperationError] = useState("");
  const [notice,setNotice] = useState("");
  const [webRemovalPending,setWebRemovalPending] = useState(false);
  const [busy,setBusy] = useState(false);
  const [dirty,setDirty] = useState(false);
  const [epoch,setEpoch] = useState(0);
  const [invalid,setInvalid] = useState<Set<string>>(new Set());
  const [search,setSearch] = useState("");
  const dirtyRef = useRef(false), busyRef = useRef(false), alive = useRef(true), inFlight = useRef(false);
  const sequence = useRef(0);
  const accept = useCallback((next: Snapshot,reset=false) => {
    setSnapshot(next); setOnline(true); setConnectionError("");
    if (!dirtyRef.current || reset) {
      setDraft(next.policy); dirtyRef.current=false; setDirty(false);
      if (reset) {setInvalid(new Set());setEpoch(n=>n+1);}
    }
  },[]);
  const refresh = useCallback(async () => {
    if (inFlight.current || busyRef.current) return;
    inFlight.current=true; const current=++sequence.current;
    try { const next=await requestService({action:"snapshot"}); if(alive.current && current===sequence.current) accept(next); }
    catch(error) {if(alive.current && current===sequence.current){setOnline(false);setConnectionError(error instanceof Error?error.message:String(error));}}
    finally {inFlight.current=false;}
  },[accept]);
  useEffect(()=>{alive.current=true;void refresh();const timer=setInterval(()=>void refresh(),2000);return()=>{alive.current=false;clearInterval(timer);};},[refresh]);
  async function mutate(request:Request, applyWeb=false) {
    if (!online || busyRef.current) return;
    busyRef.current=true;++sequence.current;setBusy(true);setNotice("");setOperationError("");
    try {let next=await requestService(request);
      const workstationConfirmed=request.action==="confirm_unlock"&&snapshot?.pending.some(item=>item.id===request.request_id&&item.scope==="workstation");
      const webConfirmed=request.action==="confirm_unlock"&&snapshot?.pending.some(item=>item.id===request.request_id&&item.scope==="web");
      if(webConfirmed||applyWeb){
        if(webConfirmed)setWebRemovalPending(true);
        accept(next,true);
        try {next=await requestService({action:"apply_web_protection"});}
        catch(error){throw new Error(`${applyWeb?"Web rule saved, but the system filter was not applied.":"Web rule unlocked, but the system filter was not removed."} Use Apply system filter to retry. ${error instanceof Error?error.message:String(error)}`);}
      }
      if(webConfirmed||(request.action==="apply_web_protection"&&!next.policy.web.enabled))setWebRemovalPending(false);
      accept(next,request.action==="save_policy"||request.action==="confirm_unlock");setNotice(workstationConfirmed?"Workstation unlocked. You can reopen its blocked apps; other active limits still apply.":applyWeb?"System configuration applied. Restart supported browsers and check coverage.":request.action==="save_policy"?"Settings saved.":request.action==="request_unlock"?"Unlock requested.":request.action==="apply_web_protection"?"System configuration applied. Check browser coverage.":request.action==="cancel_unlock"?"Countdown cancelled. The lock remains active; the next request starts the full saved delay.":"");}
    catch(error){setOperationError(error instanceof Error?error.message:String(error));}
    finally{busyRef.current=false;setBusy(false);}
  }
  function edit(update:(policy:Policy)=>Policy){if(!draft)return;setDraft(update(draft));dirtyRef.current=true;setDirty(true);setNotice("");}
  function duration(key:string,value:number|null,update:(policy:Policy,value:number)=>Policy){
    setInvalid(old=>{const next=new Set(old);if(value===null)next.add(key);else next.delete(key);return next;});
    dirtyRef.current=true;setDirty(true);if(value!==null)edit(policy=>update(policy,value));
  }
  function save() {
    if(!draft)return;
    const activateWorkstation=page==="workstation";
    if(activateWorkstation&&!draft.workstation.allowed_apps.length){setOperationError("Choose at least one allowed application from the dropdown before activating Workstation.");return;}
    const activate=page==="limits";
    const next={...draft,
      workstation:{...draft.workstation,enabled:activateWorkstation||draft.workstation.enabled},
      app_limits:draft.app_limits.map(rule=>({...rule, enabled:activate?true:rule.enabled, unlock_delay_minutes:snapshot?.policy.app_limits.find(saved=>saved.id===rule.id&&saved.enabled)?.unlock_delay_minutes??draft.app_unlock_delay_minutes})),
      evening:{...draft.evening,unlock_delay_minutes:snapshot?.policy.evening.enabled?snapshot.policy.evening.unlock_delay_minutes:draft.app_unlock_delay_minutes},
      web:{...draft.web,...(page==="web"?{enabled:true,safe_search:true}:{}),domains:draft.web.domains.map(value=>value.trim()).filter(Boolean)}};
    const parsed=policySchema.safeParse(next);
    if(!parsed.success || invalid.size){setOperationError("Check daily limits, times and unlock delays.");return;}
    void mutate({action:"save_policy",policy:parsed.data},page==="web");
  }
  const unavailable=!online||busy;
  const verifiedTime=snapshot?.verified_time;
  const webProtection=snapshot?.web_protection;
  const eveningMinute=verifiedTime?.minute;
  const timeConnectionRequired=online&&!!snapshot?.policy.evening.enabled&&verifiedTime?.status==="unavailable";
  const observing=online&&snapshot?.enforcement.status==="active";
  const commonLocked=!!snapshot&&(snapshot.policy.app_limits.some(rule=>rule.enabled)||snapshot.policy.evening.enabled);
  const appName=(scope:Scope)=>snapshot?.applications.find(app=>app.id===scope)?.name||names[scope]||scope.replace(/^app:/,"").replace(/\.desktop$/,"");
  const catalogue=(snapshot?.applications??[]).filter(app=>`${app.name} ${app.executable}`.toLowerCase().includes(search.toLowerCase()));
  function unlock(scope:Scope){
    const item=snapshot?.pending.find(p=>p.scope===scope);
    return item?<div className="waiting"><span>{item.remaining_seconds?`Unlock in ${formatDuration(item.remaining_seconds)}`:"Ready to unlock"}</span><button className="button secondary" disabled={unavailable||dirty||item.remaining_seconds>0} onClick={()=>void mutate({action:"confirm_unlock",request_id:item.id})}>{scope==="web"?"Confirm unlock and remove system filter…":"Confirm unlock"}</button><button className="text-button" disabled={unavailable||dirty} onClick={()=>void mutate({action:"cancel_unlock",request_id:item.id})}>Cancel countdown</button></div>:<button className="button secondary" disabled={unavailable||dirty} onClick={()=>void mutate({action:"request_unlock",scope})}>Request unlock</button>;
  }
  const visiblePending=snapshot?.pending.filter(item=>item.scope!=="uninstall")??[];
  const error=operationError||connectionError;
  return <div className="app-shell">
    <a className="skip-link" href="#main">Skip to content</a>
    <aside className="sidebar"><a className="wordmark" href="#main" aria-label="OFFGRID overview" onClick={()=>setPage("overview")}><img className="brand-mascot" src="/offgrid-logo-v2.png" alt=""/><span className="brand-name">OFFGRID</span></a>
      <nav aria-label="Main navigation">{pages.map(item=><button key={item.id} className={`nav-item ${page===item.id?"selected":""}`} aria-current={page===item.id?"page":undefined} onClick={()=>setPage(item.id)}><span aria-hidden="true">{item.symbol}</span>{item.label}</button>)}</nav>
      <div className="sidebar-bottom"><div className="service-status"><span className={`status-dot ${online?"connected":""}`} aria-hidden="true"/>{online?"Service connected":"Service unavailable"}</div></div>
    </aside>
    <main id="main" className="main-content"><header className="topbar"><span>{pages.find(p=>p.id===page)?.label}</span><span className="version">OFFGRID / 0.1</span></header>
      <div className="page-content"><h1>{pages.find(p=>p.id===page)?.label}</h1>
        <div className="system-banner"><div><strong>{!online?"Service unavailable":observing?"Application control active":snapshot?.enforcement.status==="degraded"?"Application control degraded":"Application control disabled"}</strong><p>{!online?"Usage accounting is paused while the service is unavailable. Missing usage cannot be reconstructed. Reopen the app to start the service again.":snapshot?.enforcement.mode==="process_runtime"?"The running service uses the previous accounting mode: background time may count. Update and restart the service to use foreground accounting.":snapshot?.enforcement.message}</p></div></div>
        <TimeConnectionNotice required={timeConnectionRequired}/>
        {error&&<div role="alert" className="message error">{error}<button className="text-button" onClick={()=>{setOperationError("");void refresh();}}>Retry</button></div>}
        {snapshot?.web_sync_required&&<p role="status" className="message">The installed web filter differs from the saved rule and may still block sites. Open Web filter and use Apply system filter to synchronize it.</p>}
        {notice&&<p role="status" className="message">{notice}</p>}
        {page==="overview"&&<>
          <section className="panel"><h2>How blocking and unlocking work</h2><p><strong>Choose an unlock delay before saving and activating a restriction. Apps are blocked according to the rule you activate; checked apps in Workstation are allowed. To remove a restriction, select Request unlock. Wait for your chosen delay, then select Confirm unlock to release that rule and reopen its apps. Other active restrictions still apply.</strong></p></section>
          <section className="panel"><h2>Unlock requests</h2>{visiblePending.length?visiblePending.map(item=><div className="pending-row" key={item.id}><strong>{appName(item.scope)}</strong>{unlock(item.scope)}</div>):<p>No pending requests</p>}</section>
          {!snapshot&&<p>Connect the service to view applications and usage.</p>}
          <div className="app-grid">{snapshot?.policy.app_limits.filter(rule=>rule.enabled).map(rule=>{const used=online?snapshot.usage_seconds[rule.id]:undefined;return <article className="app-card" key={rule.id}><div className="app-card-top"><h2>{appName(rule.id)}</h2><span className="pill active-check">✓ Limit active</span></div><div className="usage-value">{typeof used==="number"?formatDuration(used):"—"}<span>/ {time(rule.daily_limit_minutes)}</span></div><div className="meter" aria-hidden="true"><span style={{width:`${Math.min(100,(used||0)/(rule.daily_limit_minutes*60)*100)}%`}}/></div><button className="text-button" onClick={()=>setPage("limits")}>Edit limits</button></article>;})}</div>
          {snapshot?.policy.evening.enabled&&<section className="panel"><h2>Evening break</h2><p>{time(snapshot.policy.evening.start_minute)} – {time(snapshot.policy.evening.end_minute)}</p><p>{!online||eveningMinute==null?(timeConnectionRequired?"Time not verified · supported apps restricted":"Schedule status unavailable"):(snapshot.policy.evening.start_minute<snapshot.policy.evening.end_minute?eveningMinute>=snapshot.policy.evening.start_minute&&eveningMinute<snapshot.policy.evening.end_minute:eveningMinute>=snapshot.policy.evening.start_minute||eveningMinute<snapshot.policy.evening.end_minute)?"Inside evening break hours":"Outside evening break hours"}</p><button className="text-button" onClick={()=>setPage("limits")}>View evening break</button></section>}
          {snapshot?.policy.workstation.enabled&&<section className="panel"><h2>Workstation active</h2><button className="text-button" onClick={()=>setPage("workstation")}>View allowed applications</button></section>}
          {snapshot&&!snapshot.policy.app_limits.some(rule=>rule.enabled)&&!snapshot.policy.evening.enabled&&!snapshot.policy.workstation.enabled&&<p>No active application restrictions. Add applications in Time &amp; breaks.</p>}
        </>}
        {page!=="overview"&&!draft&&<section className="panel"><h2>Connect the local service</h2></section>}
        {draft&&page==="limits"&&<>
          <section className="panel"><DelayInput key={`common-${epoch}`} label="Time before unlock" value={draft.app_unlock_delay_minutes} disabled={unavailable||commonLocked} onChange={value=>duration("common",value,(policy,delay)=>({...policy,app_unlock_delay_minutes:delay}))}/>{commonLocked&&<p className="help-copy">Unlock active app limits and the evening break before changing the shared delay.</p>}</section>
          {!draft.app_limits.length&&<p>No applications added yet. Choose installed applications below.</p>}
          <section className="panel app-picker" aria-labelledby="app-picker-title"><h2 id="app-picker-title">Add application</h2><details className="workstation-picker"><summary>Choose applications · {draft.app_limits.length} selected</summary><div className="workstation-dropdown"><label className="search-field">Search applications<input type="search" disabled={unavailable} value={search} onChange={event=>setSearch(event.target.value)} placeholder="Name or executable"/></label><ul className="catalogue-list">{catalogue.map(app=><li key={app.id}><div><strong>{app.name}</strong><small>{app.supported?app.executable:app.reason||"Unsupported application"}</small></div><button className="button secondary" aria-label={`Add ${app.name}`} disabled={unavailable||!app.supported||draft.app_limits.some(rule=>rule.id===app.id)||draft.app_limits.length>=512} onClick={()=>edit(policy=>({...policy,app_limits:[...policy.app_limits,{id:app.id,enabled:false,daily_limit_minutes:60,unlock_delay_minutes:policy.app_unlock_delay_minutes}]}))}>Add</button></li>)}</ul></div></details></section>
          {draft.app_limits.map(rule=>{const locked=snapshot!.policy.app_limits.some(item=>item.id===rule.id&&item.enabled);const used=online?snapshot!.usage_seconds[rule.id]:undefined;return <section className="panel" key={rule.id}><div className="section-heading"><h2>{appName(rule.id)}</h2><span className={`pill ${locked?"active-check":""}`}>{locked?"✓ Limit active":"Not active"}</span></div><DelayInput key={`${rule.id}-${epoch}`} label="Daily limit" value={rule.daily_limit_minutes} disabled={unavailable||locked} onChange={value=>duration(rule.id,value,(policy,minutes)=>({...policy,app_limits:policy.app_limits.map(item=>item.id===rule.id?{...item,daily_limit_minutes:minutes}:item)}))}/>{locked?<div className="locked-notice"><p>Foreground time today <strong>{typeof used==="number"?formatDuration(used):"—"}</strong></p>{unlock(rule.id)}</div>:<button className="text-button" disabled={unavailable} aria-label={`Remove ${appName(rule.id)}`} onClick={()=>{edit(policy=>({...policy,app_limits:policy.app_limits.filter(item=>item.id!==rule.id)}));setInvalid(old=>{const next=new Set(old);next.delete(rule.id);return next;});}}>Remove</button>}</section>;})}
          <section className="panel"><div className="section-heading"><h2>Evening break</h2><label className={`toggle-label ${draft.evening.enabled?"active-check":""}`}><input type="checkbox" checked={draft.evening.enabled} disabled={unavailable||snapshot!.policy.evening.enabled} onChange={event=>edit(policy=>({...policy,evening:{...policy.evening,enabled:event.target.checked}}))}/>Enabled</label></div><label className="timezone-field">Reference timezone<select value={draft.evening.timezone} disabled={unavailable||commonLocked||!snapshot!.timezones?.length} onChange={event=>edit(policy=>({...policy,evening:{...policy.evening,timezone:event.target.value}}))}>{(snapshot!.timezones?.length?snapshot!.timezones:[draft.evening.timezone]).map(zone=><option key={zone} value={zone}>{zone.replaceAll("_"," ")}</option>)}</select><small>{commonLocked?"Unlock active app limits and Evening Break before changing the timezone.":"Choose your local timezone. If detection is unavailable, the initial suggestion is UTC."}</small></label><fieldset className="form-grid" disabled={unavailable||snapshot!.policy.evening.enabled}><label>From<input type="time" required value={time(draft.evening.start_minute)} onChange={event=>edit(policy=>({...policy,evening:{...policy.evening,start_minute:minute(event.target.value)}}))}/></label><label>Until<input type="time" required value={time(draft.evening.end_minute)} onChange={event=>edit(policy=>({...policy,evening:{...policy.evening,end_minute:minute(event.target.value)}}))}/></label></fieldset><p className="help-copy">The schedule uses verified Internet time in your saved timezone. The timezone is suggested at first setup; check it before activating. Later OS clock or timezone changes do not alter it. After verification it continues offline during the same boot, including suspend. A new boot needs Internet again. Without verified time, supported apps are restricted; Wi-Fi/network settings and recovery tools remain available. The unlock delay applies to changing this recurring schedule.</p>{online&&verifiedTime&&<><p>{verifiedTime.minute==null?"Reference time not available":`Reference time: ${time(verifiedTime.minute)} (${verifiedTime.timezone})`}</p>{verifiedTime.status!=="verified"&&<p className="help-copy">{verifiedTime.message}</p>}</>}{online&&!verifiedTime&&<p role="status" className="message">Update and restart the service to use Evening Break independently of the OS clock.</p>}{snapshot!.policy.evening.enabled&&unlock("evening")}</section>
          <p className="help-copy">Save your work before activation: apps may close when their limit is reached.</p>
        </>}
        {draft&&page==="web"&&<section className="panel"><div className="section-heading"><h2>Web filter</h2><span>{snapshot!.policy.web.enabled?"Rule saved":"Not active"}</span></div><fieldset className="stacked-fields" disabled={unavailable||snapshot!.policy.web.enabled}>
          <label className="check-row web-warning"><input type="checkbox" checked={draft.web.adult_content} onChange={event=>edit(policy=>({...policy,web:{...policy.web,adult_content:event.target.checked,safe_search:true}}))}/><strong className="web-warning">Block adult sites</strong></label>
          <label><span id="web-domains-label">Additional blocked sites</span><textarea aria-labelledby="web-domains-label" aria-describedby="web-browser-restart" rows={5} value={draft.web.domains.join("\n")} placeholder="example.org" onChange={event=>edit(policy=>({...policy,web:{...policy.web,domains:event.target.value.split("\n")}}))}/><strong id="web-browser-restart" className="web-warning">After applying the filter, fully close and reopen your browser for the changes to take effect.</strong></label>
          <DelayInput key={`web-${epoch}`} value={draft.web.unlock_delay_minutes} onChange={value=>duration("web",value,(policy,delay)=>({...policy,web:{...policy.web,unlock_delay_minutes:delay}}))}/>
        </fieldset><div className="rule-actions"><button className="button" disabled={unavailable||invalid.size>0} onClick={()=>{if(!dirty&&!snapshot!.policy.web.enabled&&(webRemovalPending||snapshot!.web_sync_required))void mutate({action:"apply_web_protection"});else if(dirty||!snapshot!.policy.web.enabled)save();else void mutate({action:"apply_web_protection"});}}>Apply system filter…</button><strong className="web-warning">Remember to check the “Block adult sites” box to block adult websites.</strong></div><dl className="diagnostics"><div><dt>Site filter</dt><dd>{snapshot?.diagnostics.web_filter_available?"Configuration applied":"Not applied or verified"}</dd></div><div><dt>SafeSearch</dt><dd>{snapshot?.diagnostics.safe_search_available?"Configuration applied; check browser coverage":"Not applied or verified"}</dd></div></dl>{webProtection?.proxy_requested&&<>
          {!webProtection.proxy_configured&&<div className="web-coverage">
            <p><strong>VPN-compatible filter prepared; web protection is currently off</strong></p>
            <p className="help-copy">Use Apply system filter to activate the local browser filter.</p>
          </div>}
          {webProtection.browsers.length>0&&<p>Managed browser configuration: {webProtection.browsers.join(", ")}</p>}
          {webProtection.engines.length>0&&<p>SafeSearch endpoints: {webProtection.engines.join(", ")}</p>}
        </>}{snapshot!.policy.web.enabled&&unlock("web")}</section>}
        {draft&&page==="workstation"&&<>
          {!snapshot!.workstation_available&&<p role="status" className="message">The running service needs an update and restart to use Workstation. Your list has not been activated.</p>}
          <Workstation key={`workstation-${epoch}`} value={draft.workstation} applications={snapshot!.applications} locked={snapshot!.policy.workstation.enabled} unavailable={unavailable||!snapshot!.workstation_available} onChange={value=>edit(policy=>({...policy,workstation:value}))} onDelay={value=>duration("workstation",value,(policy,delay)=>({...policy,workstation:{...policy.workstation,unlock_delay_minutes:delay}}))}/>
          {snapshot!.policy.workstation.enabled&&<section className="panel"><h2>Unlock Workstation</h2>{unlock("workstation")}</section>}
        </>}
        {snapshot&&page==="passwords"&&<>{dirty&&<p className="message">Save or discard other policy changes before using Password handler.</p>}<PasswordHandler snapshot={snapshot} unavailable={unavailable||dirty} onSnapshot={next=>{++sequence.current;accept(next,true);}} unlock={unlock("passwords")}/></>}
        {draft&&page==="settings"&&<RemovalProtection/>}
        {draft&&page!=="overview"&&page!=="web"&&(page!=="passwords"||dirty)&&(page!=="settings"||dirty)&&<div className="save-bar"><span>{dirty?"Unsaved changes":"Settings synchronized"}</span><div>{dirty&&<button className="button secondary" disabled={busy} onClick={()=>{setDraft(snapshot!.policy);dirtyRef.current=false;setDirty(false);setInvalid(new Set());setEpoch(n=>n+1);}}>Discard changes</button>}<button className="button" disabled={unavailable||(page==="workstation"&&(!snapshot!.workstation_available||snapshot!.policy.workstation.enabled))||((page==="passwords"||page==="settings")&&!dirty)||invalid.size>0} onClick={save}>{busy?"Saving…":page==="limits"?"Save and activate":page==="workstation"?"Apply setup":"Save settings"}</button></div></div>}
      </div>
    </main>
  </div>;
}
