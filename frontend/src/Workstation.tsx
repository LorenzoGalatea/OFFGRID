import { useState } from "react";
import type { Policy, Snapshot } from "./api";
import DelayInput from "./DelayInput";

type Props = {
  value: Policy["workstation"];
  applications: Snapshot["applications"];
  locked: boolean;
  unavailable: boolean;
  onChange: (value: Policy["workstation"]) => void;
  onDelay: (value: number | null) => void;
};
export default function Workstation({value, applications, locked, unavailable, onChange, onDelay}: Props) {
  const [search, setSearch] = useState("");
  // Multiple launchers for one executable are one controllable application.
  const groups = new Map<string, Snapshot["applications"]>();
  for (const app of applications.filter(app=>app.supported)) {
    groups.set(app.executable,[...(groups.get(app.executable)??[]),app]);
  }
  const controlled = [...groups.values()].map(group=>group[0]);
  const aliases = (app:Snapshot["applications"][number])=>groups.get(app.executable)??[app];
  const isAllowed = (app:Snapshot["applications"][number])=>aliases(app).some(alias=>value.allowed_apps.includes(alias.id));
  const selected = controlled.filter(isAllowed);
  const filtered = [...controlled,...applications.filter(app=>!app.supported)]
    .filter(app=>aliases(app).some(alias=>`${alias.name} ${alias.executable}`.toLowerCase().includes(search.toLowerCase())))
    .sort((a,b)=>a.name.localeCompare(b.name));
  return <section className="panel workstation-panel" aria-labelledby="workstation-title">
    <h2 id="workstation-title">Choose what you can use</h2>
    <p><strong>Checked = allowed. Unchecked = blocked while Workstation is active.</strong></p>
    <p className="workstation-state">{locked?"Workstation is active. Request an unlock before changing the allowed apps.":"Select Apply setup to activate Workstation. Existing daily limits still apply to allowed apps."}</p>
    <details className="workstation-picker">
      <summary>Choose allowed apps · {selected.length} selected</summary>
      <div className="workstation-dropdown">
        <label className="search-field">Find an application<input type="search" value={search} onChange={event=>setSearch(event.target.value)} placeholder="Search by name"/></label>
        <div className="workstation-options" role="group" aria-label="Allowed applications">
          {filtered.map(app=>app.supported?<label className="workstation-option" key={app.id}>
            <input type="checkbox" checked={isAllowed(app)} disabled={unavailable||locked} onChange={event=>onChange({...value,allowed_apps:event.target.checked?[...value.allowed_apps,app.id]:value.allowed_apps.filter(id=>!aliases(app).some(alias=>alias.id===id))})}/>
            <span>{app.name}</span><small className={isAllowed(app)?"allowed-label":""}>{isAllowed(app)?"Allowed":"Block when active"}</small>
          </label>:<div className="workstation-option workstation-excluded" key={app.id}><span>{app.name}</span><small>Outside this mode · {app.reason||"Not supported"}</small></div>)}
          {!filtered.length&&<p>No matching applications.</p>}
        </div>
      </div>
    </details>
    <div className="workstation-counts"><span><strong>{selected.length}</strong> allowed</span><span><strong>{controlled.length-selected.length}</strong> to block when active</span></div>
    <DelayInput label="Wait before changing Workstation" value={value.unlock_delay_minutes} disabled={unavailable||locked} onChange={onDelay}/>
  </section>;
}
