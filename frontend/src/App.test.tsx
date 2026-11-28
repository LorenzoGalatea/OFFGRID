import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { requestService, type Snapshot } from "./api";
vi.mock("./api", async()=>({...await vi.importActual("./api"),requestService:vi.fn()}));
const request=vi.mocked(requestService);
const state:Snapshot={
 schema_version:1,administrator_required:false, timezones:["America/Los_Angeles","America/New_York","Etc/UTC","Europe/Rome"], verified_time:{status:"verified",timezone:"Europe/Rome",unix_seconds:1794823200,minute:540,last_sync_age_seconds:0,message:"Verified test reference"}, password_handler_available:true,passwords_stored:false, policy:{password_handler:{enabled:false,unlock_delay_minutes:30},workstation:{enabled:false,allowed_apps:[],unlock_delay_minutes:30},app_unlock_delay_minutes:60,
 app_limits:["telegram","discord","browser"].map(id=>({id,enabled:id==="telegram",daily_limit_minutes:30,unlock_delay_minutes:60})),
 evening:{timezone:"Europe/Rome",enabled:false,start_minute:1320,end_minute:420,unlock_delay_minutes:60},
 web:{enabled:false,adult_content:true,safe_search:true,domains:[],unlock_delay_minutes:60},uninstall:{protected:false,unlock_delay_minutes:60}},
 pending:[{id:12,scope:"telegram",remaining_seconds:60}],usage_seconds:{telegram:0,discord:0,browser:0},
 applications:[{id:"app:firefox.desktop",name:"Firefox",executable:"/usr/bin/firefox",supported:true,reason:null},{id:"app:terminal.desktop",name:"Terminal",executable:"/usr/bin/gnome-terminal",supported:false,reason:"Required for recovery"}],
 enforcement:{mode:"foreground",status:"disabled",message:"Test control disabled."},
 diagnostics:{session_type:"wayland",desktop:"GNOME",distribution:"Ubuntu",active_window_available:false,enforcement_available:false,web_filter_available:false,safe_search_available:false,uninstall_guard_available:false,warnings:[]},workstation_available:true,web_sync_required:false,clock_notice:false
};
beforeEach(()=>{request.mockReset();});
async function limits(){render(<App/>);await screen.findByText("Unlock in 00:01:00");fireEvent.click(screen.getByRole("button",{name:/Time & breaks/}));}
describe("OFFGRID",()=>{
 it("shows prepared proxy as inactive without claiming SafeSearch coverage",async()=>{
   request.mockResolvedValue({...state,web_protection:{proxy_requested:true,proxy_configured:false,browsers:[],engines:[],warnings:[]}});
   render(<App/>);await screen.findByText("Unlock in 00:01:00");
   fireEvent.click(screen.getByRole("button",{name:/Web filter/}));
   expect(screen.getByText("VPN-compatible filter prepared; web protection is currently off")).toBeInTheDocument();
   expect(screen.queryByText(/SafeSearch endpoints:/)).not.toBeInTheDocument();
 });
 it("shows configured proxy coverage without the removed technical warning",async()=>{
   request.mockResolvedValue({...state,policy:{...state.policy,web:{...state.policy.web,enabled:true}},web_protection:{proxy_requested:true,proxy_configured:true,browsers:["Firefox (Snap, connection required)"],engines:["Google","Bing"],warnings:["Brave Snap is outside verified coverage."]}});
   render(<App/>);await screen.findByText("Unlock in 00:01:00");
   fireEvent.click(screen.getByRole("button",{name:/Web filter/}));
   expect(screen.queryByText("Local browser filter configured")).not.toBeInTheDocument();
   expect(screen.queryByText(/The filter checks domains/)).not.toBeInTheDocument();
   expect(screen.getByText("SafeSearch endpoints: Google, Bing")).toBeInTheDocument();
   expect(screen.queryByText("Brave Snap is outside verified coverage.")).not.toBeInTheDocument();
 });
 it("warns when the connected service still counts background time",async()=>{request.mockResolvedValue({...state,enforcement:{mode:"process_runtime",status:"active",message:"Previous service"}});render(<App/>);expect(await screen.findByText(/background time may count/i)).toBeInTheDocument();});
 it("removes system web configuration after confirmation and reports a retry on failure",async()=>{
   const webReady={...state,pending:[{id:20,scope:"web",remaining_seconds:0}],web_sync_required:true,policy:{...state.policy,web:{...state.policy.web,enabled:true}}};
   request.mockImplementation(async action=>{
     if(action.action==="confirm_unlock")return {...webReady,pending:[],policy:{...webReady.policy,web:{...webReady.policy.web,enabled:false}}};
     if(action.action==="apply_web_protection")throw new Error("Authentication cancelled");
     return webReady;
   });
   render(<App/>);
   fireEvent.click(await screen.findByRole("button",{name:"Confirm unlock and remove system filter…"}));
   expect(await screen.findByRole("alert")).toHaveTextContent("system filter was not removed");
   expect(request).toHaveBeenCalledWith({action:"apply_web_protection"});
   expect(screen.getByText(/installed web filter differs/)).toBeInTheDocument();
 });
 it("offers a separate Workstation page with a collapsed searchable selection",async()=>{
   request.mockImplementation(async action=>action.action==="save_policy"?{...state,policy:action.policy}:state);
   render(<App/>);await screen.findByText("Unlock in 00:01:00");
   fireEvent.click(screen.getByRole("button",{name:/Settings/}));
   expect(screen.queryByRole("heading",{name:"Choose what you can use"})).not.toBeInTheDocument();
   fireEvent.click(screen.getByRole("button",{name:/Workstation/}));
   expect(screen.getByRole("heading",{level:1,name:"Workstation"})).toBeInTheDocument();
   const picker=screen.getByText(/Choose allowed apps/).closest("details")!;
   expect(picker).not.toHaveAttribute("open");
   fireEvent.click(within(picker).getByText(/Choose allowed apps/));
   expect(screen.getByText(/Checked = allowed/)).toBeInTheDocument();
   expect(screen.queryByRole("checkbox",{name:/Use Workstation/})).not.toBeInTheDocument();
   const group=screen.getByRole("group",{name:"Allowed applications"});
   fireEvent.click(within(group).getByRole("checkbox",{name:/Firefox/}));
   expect(within(group).getByText("Allowed")).toBeInTheDocument();
   expect(within(group).queryByRole("checkbox",{name:/Terminal/})).not.toBeInTheDocument();
   fireEvent.change(screen.getByRole("searchbox",{name:"Find an application"}),{target:{value:"Firefox"}});
   expect(within(group).queryByText("Terminal")).not.toBeInTheDocument();
   fireEvent.click(screen.getByRole("button",{name:"Apply setup"}));
   await waitFor(()=>expect(request).toHaveBeenCalledWith({action:"save_policy",policy:{...state.policy,workstation:{enabled:true,allowed_apps:["app:firefox.desktop"],unlock_delay_minutes:30}}}));
 });
 it("requires an allowed app before activating Workstation",async()=>{
   request.mockResolvedValue(state);render(<App/>);await screen.findByText("Unlock in 00:01:00");
   fireEvent.click(screen.getByRole("button",{name:/Workstation/}));
   fireEvent.click(screen.getByRole("button",{name:"Apply setup"}));
   expect(await screen.findByRole("alert")).toHaveTextContent("Choose at least one allowed application");
   expect(request.mock.calls.some(([r])=>r.action==="save_policy")).toBe(false);
 });
 it("does not offer activation against an older service without Workstation support",async()=>{
   request.mockResolvedValue({...state,workstation_available:false});render(<App/>);await screen.findByText("Unlock in 00:01:00");
   fireEvent.click(screen.getByRole("button",{name:/Workstation/}));
   expect(screen.getByText(/running service needs an update/)).toBeInTheDocument();
   expect(screen.getByRole("button",{name:"Apply setup"})).toBeDisabled();
 });
 it("shows offline state without invented data",async()=>{request.mockRejectedValue(new Error("Service offline."));render(<App/>);expect(await screen.findByRole("alert")).toHaveTextContent("Service offline.");fireEvent.click(screen.getByRole("button",{name:/Time & breaks/}));expect(screen.getByText("Connect the local service")).toBeInTheDocument();expect(screen.queryByRole("button",{name:"Save and activate"})).not.toBeInTheDocument();});
 it("uses authoritative timers and refuses early UI confirmation",async()=>{request.mockResolvedValue(state);render(<App/>);await screen.findByText("Unlock in 00:01:00");expect(screen.getByRole("button",{name:"Confirm unlock"})).toBeDisabled();});
 it("confirms a ready request using its service ID",async()=>{request.mockResolvedValue({...state,pending:[{...state.pending[0],remaining_seconds:0}]});render(<App/>);const confirm=await screen.findByRole("button",{name:"Confirm unlock"});request.mockResolvedValueOnce({...state,pending:[]});fireEvent.click(confirm);await waitFor(()=>expect(request).toHaveBeenCalledWith({action:"confirm_unlock",request_id:12}));expect(await screen.findByText("No pending requests")).toBeInTheDocument();});
 it("shows one shared delay, one activation action and green active limits",async()=>{request.mockResolvedValue(state);await limits();expect(screen.getAllByText("Time before unlock")).toHaveLength(1);expect(screen.getAllByRole("button",{name:"Save and activate"})).toHaveLength(1);const shared=screen.getByText("Time before unlock").closest("fieldset")!;expect(within(shared).getByRole("spinbutton",{name:"hours"})).toBeDisabled();expect(screen.getByText("✓ Limit active")).toHaveClass("active-check");const panel=screen.getByRole("heading",{name:"Telegram"}).closest("section")!;expect(within(panel).getByRole("spinbutton",{name:"hours"})).toBeDisabled();expect(document.querySelector(".overview-hero")).not.toBeInTheDocument();expect(document.querySelector(".eyebrow")).not.toBeInTheDocument();});
 it("adds an app, converts daily hours and activates the entire selected list once",async()=>{request.mockImplementation(async action=>action.action==="save_policy"?{...state,policy:action.policy}:state);await limits();fireEvent.click(screen.getByText(/Choose applications ·/));expect(screen.getByRole("button",{name:"Add Terminal"})).toBeDisabled();fireEvent.click(screen.getByRole("button",{name:"Add Firefox"}));const panel=screen.getByRole("heading",{name:"Firefox"}).closest("section")!;fireEvent.change(within(panel).getByRole("spinbutton",{name:"hours"}),{target:{value:"2"}});fireEvent.change(within(panel).getByRole("spinbutton",{name:"minutes"}),{target:{value:"15"}});fireEvent.click(screen.getByRole("button",{name:"Save and activate"}));await waitFor(()=>expect(request).toHaveBeenCalledWith({action:"save_policy",policy:{...state.policy,app_limits:[...state.policy.app_limits.map(rule=>({...rule,enabled:true})),{id:"app:firefox.desktop",enabled:true,daily_limit_minutes:135,unlock_delay_minutes:60}]}}));});
 it("updates a common delay for inactive apps and the evening break",async()=>{const inactive={...state,pending:[],policy:{...state.policy,app_limits:state.policy.app_limits.map(rule=>({...rule,enabled:false}))}};request.mockImplementation(async action=>action.action==="save_policy"?{...inactive,policy:action.policy}:inactive);render(<App/>);await screen.findByText("No pending requests");fireEvent.click(screen.getByRole("button",{name:/Time & breaks/}));const shared=screen.getByText("Time before unlock").closest("fieldset")!;fireEvent.change(within(shared).getByRole("spinbutton",{name:"hours"}),{target:{value:"2"}});fireEvent.click(screen.getByRole("button",{name:"Save and activate"}));await waitFor(()=>expect(request).toHaveBeenCalledWith({action:"save_policy",policy:{...inactive.policy,app_unlock_delay_minutes:120,app_limits:inactive.policy.app_limits.map(rule=>({...rule,enabled:true,unlock_delay_minutes:120})),evening:{...inactive.policy.evening,unlock_delay_minutes:120}}}));});
 it("preserves edits and save errors through polling",async()=>{let poll:(()=>void)|undefined;vi.spyOn(globalThis,"setInterval").mockImplementation(((fn:()=>void)=>{poll=fn;return 0;}) as unknown as typeof setInterval);request.mockResolvedValue(state);await limits();const panel=screen.getByRole("heading",{name:"Discord"}).closest("section")!;const hours=within(panel).getByRole("spinbutton",{name:"hours"});fireEvent.change(hours,{target:{value:"3"}});await act(async()=>poll?.());expect(hours).toHaveValue(3);request.mockRejectedValueOnce(new Error("Disk is read-only."));fireEvent.click(screen.getByRole("button",{name:"Save and activate"}));expect(await screen.findByRole("alert")).toHaveTextContent("Disk is read-only.");request.mockResolvedValue(state);await act(async()=>poll?.());expect(screen.getByRole("alert")).toHaveTextContent("Disk is read-only.");expect(hours).toHaveValue(3);});
 it("saves and applies web settings in one action with automatic SafeSearch",async()=>{
   let current={...state,policy:{...state.policy,web:{...state.policy.web,safe_search:false}}};
   request.mockImplementation(async action=>{if(action.action==="save_policy")current={...current,policy:action.policy};return current;});
   render(<App/>);await screen.findByText("Unlock in 00:01:00");
   fireEvent.click(screen.getByRole("button",{name:/Web filter/}));
   expect(screen.queryByRole("checkbox",{name:"Enabled"})).not.toBeInTheDocument();
   expect(screen.queryByRole("checkbox",{name:"Enforce SafeSearch"})).not.toBeInTheDocument();
   expect(screen.getByText("Block adult sites")).toHaveClass("web-warning");
   expect(screen.getByText(/Remember to check/).closest(".rule-actions")).toContainElement(screen.getByRole("button",{name:"Apply system filter…"}));
   const restartWarning=screen.getByText(/fully close and reopen your browser/);
   expect(restartWarning).toHaveClass("web-warning");
   expect(restartWarning.tagName).toBe("STRONG");
   expect(screen.getByRole("textbox",{name:"Additional blocked sites"})).toHaveAccessibleDescription(restartWarning.textContent!);
   expect(screen.queryByRole("button",{name:"Save settings"})).not.toBeInTheDocument();
   fireEvent.change(screen.getByRole("textbox",{name:/Additional blocked sites/}),{target:{value:" example.org\n\nsecond.org\n"}});
   fireEvent.click(screen.getByRole("button",{name:"Apply system filter…"}));
   await waitFor(()=>expect(request).toHaveBeenCalledWith({action:"apply_web_protection"}));
   expect(request).toHaveBeenCalledWith({action:"save_policy",policy:{...state.policy,web:{...state.policy.web,enabled:true,safe_search:true,domains:["example.org","second.org"]}}});
   expect(request.mock.calls.findIndex(([r])=>r.action==="save_policy")).toBeLessThan(request.mock.calls.findIndex(([r])=>r.action==="apply_web_protection"));
 });
 it("reports failed web authentication and lets the saved rule be reapplied",async()=>{
   let current=state;
   request.mockImplementation(async action=>{if(action.action==="save_policy")current={...state,policy:action.policy};if(action.action==="apply_web_protection")throw new Error("Authentication cancelled");return current;});
   render(<App/>);await screen.findByText("Unlock in 00:01:00");fireEvent.click(screen.getByRole("button",{name:/Web filter/}));fireEvent.click(screen.getByRole("button",{name:"Apply system filter…"}));
   expect(await screen.findByRole("alert")).toHaveTextContent("Web rule saved, but the system filter was not applied");
   expect(screen.getByRole("button",{name:"Apply system filter…"})).not.toBeDisabled();
   expect(screen.getAllByText("Not applied or verified")).toHaveLength(2);
 });
 it("shows requests before active restrictions, excludes inactive apps and includes evening status",async()=>{
   request.mockResolvedValue({...state,service_local_minute:540,policy:{...state.policy,evening:{...state.policy.evening,enabled:true}}});
   render(<App/>);await screen.findByText("Unlock in 00:01:00");
   expect(screen.getByRole("heading",{name:"Unlock requests"}).compareDocumentPosition(screen.getByRole("heading",{name:"Telegram"})) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
   expect(screen.queryByRole("heading",{name:"Browser"})).not.toBeInTheDocument();
   expect(screen.queryByRole("heading",{name:"Discord"})).not.toBeInTheDocument();
   expect(screen.getByText("Outside evening break hours")).toBeInTheDocument();
 });
 it("starts a clean installation without application rows and offers the actual catalogue",async()=>{
   request.mockResolvedValue({...state,pending:[],usage_seconds:{},policy:{...state.policy,app_limits:[]}});render(<App/>);await screen.findByText("No pending requests");
   fireEvent.click(screen.getByRole("button",{name:/Time & breaks/}));
   expect(screen.getByText(/No applications added yet/)).toBeInTheDocument();
   expect(screen.queryByRole("heading",{name:"Browser"})).not.toBeInTheDocument();
   fireEvent.click(screen.getByText(/Choose applications ·/));
   expect(screen.getByRole("button",{name:"Add Firefox"})).not.toBeDisabled();
 });
 it("puts unlock requests before active limits and shows the evening schedule at nine",async()=>{
   request.mockResolvedValue({...state,service_local_minute:540,policy:{...state.policy,evening:{...state.policy.evening,enabled:true}}});
   render(<App/>);await screen.findByText("Unlock in 00:01:00");
   expect(screen.queryByRole("heading",{name:"Browser"})).not.toBeInTheDocument();
   expect(screen.queryByRole("heading",{name:"Discord"})).not.toBeInTheDocument();
   expect(screen.getByText("Outside evening break hours")).toBeInTheDocument();
   const requests=screen.getByRole("heading",{name:"Unlock requests"}).closest("section")!;
   const grid=document.querySelector(".app-grid")!;
   expect(requests.compareDocumentPosition(grid)&Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
 });
 it("starts a fresh installation with the searchable catalogue and no app limits",async()=>{
   request.mockResolvedValue({...state,pending:[],policy:{...state.policy,app_limits:[]},usage_seconds:{}});
   render(<App/>);await screen.findByText("No pending requests");
   fireEvent.click(screen.getByRole("button",{name:/Time & breaks/}));
   expect(screen.getByText(/No applications added yet/)).toBeInTheDocument();
   expect(screen.queryByRole("heading",{name:"Browser"})).not.toBeInTheDocument();
   fireEvent.click(screen.getByText(/Choose applications ·/));
   expect(screen.getByRole("button",{name:"Add Firefox"})).toBeInTheDocument();
 });

 it("retries failed web removal without reactivating the unlocked rule",async()=>{
   let current={...state,pending:[{id:20,scope:"web",remaining_seconds:0}],web_sync_required:false,policy:{...state.policy,web:{...state.policy.web,enabled:true}}};
   let attempts=0;
   request.mockImplementation(async action=>{
     if(action.action==="confirm_unlock")current={...current,pending:[],web_sync_required:true,policy:{...current.policy,web:{...current.policy.web,enabled:false}}};
     if(action.action==="apply_web_protection"){attempts++;if(attempts===1)throw new Error("Authentication cancelled");current={...current,web_sync_required:false};}
     return current;
   });
   render(<App/>);fireEvent.click(await screen.findByRole("button",{name:"Confirm unlock and remove system filter…"}));
   expect(await screen.findByRole("alert")).toHaveTextContent("system filter was not removed");
   fireEvent.click(screen.getByRole("button",{name:/Web filter/}));
   fireEvent.click(screen.getByRole("button",{name:"Apply system filter…"}));
   await waitFor(()=>expect(attempts).toBe(2));
   expect(request.mock.calls.some(([r])=>r.action==="save_policy")).toBe(false);
   expect(current.policy.web.enabled).toBe(false);
 });

 it("removes legacy delay controls and legacy unlock rows even for old saved state",async()=>{
   request.mockResolvedValue({...state,policy:{...state.policy,uninstall:{protected:true,unlock_delay_minutes:60}},pending:[{id:30,scope:"uninstall",remaining_seconds:60}]});
   render(<App/>);await screen.findByText("No pending requests");
   expect(screen.queryByText("Uninstall")).not.toBeInTheDocument();
   fireEvent.click(screen.getByRole("button",{name:/Settings/}));
   expect(screen.queryByText(/Legacy policy delay/)).not.toBeInTheDocument();
   expect(screen.queryByRole("checkbox",{name:"Require delay"})).not.toBeInTheDocument();
   expect(screen.queryByText("Time before unlock")).not.toBeInTheDocument();
   expect(screen.queryByRole("button",{name:"Request unlock"})).not.toBeInTheDocument();
   expect(screen.queryByRole("heading",{name:"System status"})).not.toBeInTheDocument();
 });

 it("requires Internet with a popup when evening time is unverified",async()=>{
   request.mockResolvedValue({...state,verified_time:{status:"unavailable",timezone:"Europe/Rome",unix_seconds:null,minute:null,last_sync_age_seconds:null,message:"Waiting for Internet"},policy:{...state.policy,evening:{...state.policy.evening,enabled:true}}});
   render(<App/>);expect(await screen.findByRole("alertdialog")).toHaveTextContent("Internet connection required");
   expect(screen.getByRole("alertdialog")).toHaveTextContent("Wi-Fi or network settings");
   expect(screen.getByText("Time not verified · supported apps restricted")).toBeInTheDocument();
   fireEvent.click(screen.getByRole("button",{name:"Got it"}));
   expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
   expect(request.mock.calls.some(([r])=>r.action==="confirm_unlock")).toBe(false);
 });
 it("does not use the old system-time field to decide evening status",async()=>{
   request.mockResolvedValue({...state,verified_time:undefined,service_local_minute:540,policy:{...state.policy,evening:{...state.policy.evening,enabled:true}}});
   render(<App/>);await screen.findByText("Unlock in 00:01:00");
   expect(screen.getByText("Schedule status unavailable")).toBeInTheDocument();
   fireEvent.click(screen.getByRole("button",{name:/Time & breaks/}));
   expect(screen.getByText(/Update and restart the service to use Evening Break/)).toBeInTheDocument();
 });
 it("uses verified holdover time in the schedule while offline",async()=>{
   request.mockResolvedValue({...state,service_local_minute:60,verified_time:{...state.verified_time!,status:"holdover",minute:540,message:"Verified boot-time reference retained while offline"},policy:{...state.policy,evening:{...state.policy.evening,enabled:true}}});
   render(<App/>);await screen.findByText("Outside evening break hours");
   expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
   fireEvent.click(screen.getByRole("button",{name:/Time & breaks/}));
   expect(screen.getByText("Reference time: 09:00 (Europe/Rome)")).toBeInTheDocument();
   expect(screen.queryByText(/Service local time/)).not.toBeInTheDocument();
 });

 it("lets a new user choose a US timezone before activating the evening schedule",async()=>{
   const fresh={...state,pending:[],policy:{...state.policy,app_limits:[],evening:{...state.policy.evening,timezone:"America/Los_Angeles"}}};
   request.mockImplementation(async action=>action.action==="save_policy"?{...fresh,policy:action.policy}:fresh);
   render(<App/>);await screen.findByText("No pending requests");fireEvent.click(screen.getByRole("button",{name:/Time & breaks/}));
   const zone=screen.getByRole("combobox",{name:/Reference timezone/});expect(zone).toHaveValue("America/Los_Angeles");expect(zone).not.toBeDisabled();
   fireEvent.change(zone,{target:{value:"America/New_York"}});
   fireEvent.click(screen.getByRole("checkbox",{name:"Enabled"}));fireEvent.click(screen.getByRole("button",{name:"Save and activate"}));
   await waitFor(()=>expect(request).toHaveBeenCalledWith({action:"save_policy",policy:{...fresh.policy,evening:{...fresh.policy.evening,timezone:"America/New_York",enabled:true}}}));
 });
 it("locks timezone selection while any daily limit or evening schedule is active",async()=>{
   request.mockResolvedValue(state);render(<App/>);await screen.findByText("Unlock in 00:01:00");
   fireEvent.click(screen.getByRole("button",{name:/Time & breaks/}));
   expect(screen.getByRole("combobox",{name:/Reference timezone/})).toBeDisabled();
   expect(screen.getByText(/Unlock active app limits and Evening Break before changing the timezone/)).toBeInTheDocument();
 });
 it("shows the verified reference in the saved US timezone",async()=>{
   request.mockResolvedValue({...state,verified_time:{...state.verified_time!,timezone:"America/New_York",minute:540},policy:{...state.policy,evening:{...state.policy.evening,timezone:"America/New_York"}}});
   render(<App/>);await screen.findByText("Unlock in 00:01:00");fireEvent.click(screen.getByRole("button",{name:/Time & breaks/}));
   expect(screen.getByText("Reference time: 09:00 (America/New_York)")).toBeInTheDocument();
 });

});
it("cancels a countdown by its service ID and keeps the saved delay",async()=>{
  request.mockImplementation(async action=>action.action==="cancel_unlock"?{...state,pending:[]}:state);
  render(<App/>);fireEvent.click(await screen.findByRole("button",{name:"Cancel countdown"}));
  await waitFor(()=>expect(request).toHaveBeenCalledWith({action:"cancel_unlock",request_id:12}));
  expect(await screen.findByText(/next request starts the full saved delay/)).toBeInTheDocument();
  expect(screen.getByRole("heading",{name:"Telegram"})).toBeInTheDocument();
});
it("keeps the app picker collapsed and omits website timers",async()=>{
  request.mockResolvedValue(state);await limits();
  const app=screen.getByText(/Choose applications ·/).closest("details")!;
  expect(app).not.toHaveAttribute("open");
  expect(screen.getByLabelText("Search applications").closest("details")).toBe(app);
  expect(screen.queryByRole("heading",{name:"Website daily limits"})).not.toBeInTheDocument();
  expect(screen.queryByText(/Choose websites ·/)).not.toBeInTheDocument();
  fireEvent.click(within(app).getByText(/Choose applications ·/));
  expect(screen.getByRole("button",{name:"Add Firefox"})).toBeInTheDocument();
});

it('confirms Workstation unlock, enables editing again and explains reopening',async()=>{
 const active={...state,pending:[{id:20,scope:'workstation' as const,remaining_seconds:0}],policy:{...state.policy,workstation:{enabled:true,allowed_apps:['app:firefox.desktop' as const],unlock_delay_minutes:1}}};
 request.mockResolvedValue(active);render(<App/>);
 await screen.findByText('Ready to unlock');fireEvent.click(screen.getByRole('button',{name:/Workstation/}));
 expect(screen.getByRole('button',{name:'Apply setup'})).toBeDisabled();
 request.mockResolvedValue({...active,pending:[],policy:{...active.policy,workstation:{...active.policy.workstation,enabled:false}}});
 fireEvent.click(screen.getByRole('button',{name:'Confirm unlock'}));
 expect(await screen.findByText('Workstation unlocked. You can reopen its blocked apps; other active limits still apply.')).toBeInTheDocument();
 expect(request).toHaveBeenCalledWith({action:'confirm_unlock',request_id:20});
 expect(screen.getByRole('button',{name:'Apply setup'})).toBeEnabled();
});
it('explains blocking and unlocking in at most five bold Overview sentences',async()=>{
 request.mockResolvedValue(state);render(<App/>);await screen.findByText('Unlock in 00:01:00');
 const section=screen.getByRole('heading',{name:'How blocking and unlocking work'}).closest('section')!;
 const copy=section.querySelector('p > strong')!;expect(copy).not.toBeNull();
 expect(copy.textContent?.match(/\./g)?.length).toBeLessThanOrEqual(5);
 expect(copy).toHaveTextContent('Request unlock');expect(copy).toHaveTextContent('Confirm unlock');
});
it('omits the requested verified-time and Web filter technical paragraphs',async()=>{
 const message='Time verified with Google and Cloudflare, advanced using elapsed boot time. Changes to the OS date, clock or timezone do not change this schedule.';
 request.mockResolvedValue({...state,verified_time:{...state.verified_time!,message},web_protection:{proxy_requested:true,proxy_configured:true,browsers:[],engines:[],warnings:['Brave Snap is installed: test','Firefox Snap requires the firefox:etc-firefox system-files connection.','Managed browsers use the local proxy before the system VPN. Verify actual VPN egress, especially with split tunneling; browser VPN extensions may conflict.']}});
 await limits();expect(screen.queryByText(message)).not.toBeInTheDocument();
 fireEvent.click(screen.getByRole('button',{name:/Web filter/}));
 expect(screen.queryByText(/Administrator authentication required\. If cancelled/)).not.toBeInTheDocument();
 expect(screen.queryByText(/Brave Snap is installed/)).not.toBeInTheDocument();expect(screen.queryByText(/firefox:etc-firefox/)).not.toBeInTheDocument();expect(screen.queryByText(/split tunneling/)).not.toBeInTheDocument();
});
