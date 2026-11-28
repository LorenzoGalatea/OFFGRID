import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import PasswordHandler from "./PasswordHandler";
import { requestService, requestPasswordKeyring, snapshotSchema } from "./api";
vi.mock("./api",async()=>({...await vi.importActual("./api"),requestService:vi.fn(),requestPasswordKeyring:vi.fn()}));
const request=vi.mocked(requestService);
const snapshot=snapshotSchema.parse({schema_version:1,policy:{app_limits:[],evening:{enabled:false,start_minute:1320,end_minute:420,unlock_delay_minutes:30},web:{enabled:false,adult_content:true,safe_search:true,domains:[],unlock_delay_minutes:30},uninstall:{protected:false,unlock_delay_minutes:30}},pending:[],usage_seconds:{},diagnostics:{session_type:"wayland",desktop:"GNOME",distribution:"Ubuntu",active_window_available:false,enforcement_available:false,web_filter_available:false,safe_search_available:false,uninstall_guard_available:false,warnings:[]},clock_notice:false,password_handler_available:true});
const master="my private master passphrase";
const oldEntries=[{title:"My previous account",password:"private password"}];
const fill=(name:string,value:string)=>fireEvent.change(screen.getByLabelText(name),{target:{value}});
beforeEach(()=>{request.mockReset();vi.mocked(requestPasswordKeyring).mockReset();});
afterEach(()=>vi.useRealTimers());

it("saves a single multiline list, preserving spaces and clearing secrets on success",async()=>{
  const accept=vi.fn();request.mockResolvedValue({...snapshot,passwords_stored:true,policy:{...snapshot.policy,password_handler:{enabled:true,unlock_delay_minutes:30}}});
  render(<PasswordHandler snapshot={snapshot} unavailable={false} onSnapshot={accept} unlock={null}/>);
  expect(screen.queryByLabelText("Title")).not.toBeInTheDocument();
  expect(screen.queryByRole("button",{name:"Add another password"})).not.toBeInTheDocument();
  expect(screen.getAllByText("Time before unlock")).toHaveLength(1);
  fireEvent.click(screen.getByRole("checkbox",{name:"Use a separate master passphrase"}));
  fill("Master passphrase",master);fill("Confirm master passphrase",master);fill("Passwords"," leading and trailing \n\nsecond secret");
  fireEvent.click(screen.getByRole("button",{name:"Save and lock"}));
  await waitFor(()=>expect(request).toHaveBeenCalledWith({action:"store_passwords",master_password:master,entries:[{title:"Password 1",password:" leading and trailing "},{title:"Password 2",password:"second secret"}],unlock_delay_minutes:30}));
  await waitFor(()=>expect(accept).toHaveBeenCalled());
  expect(screen.getByLabelText("Master passphrase")).toHaveValue("");expect(screen.getByLabelText("Passwords")).toHaveValue("");
});
it("requires master confirmation before saving a new list",()=>{
  render(<PasswordHandler snapshot={snapshot} unavailable={false} onSnapshot={vi.fn()} unlock={null}/>);
  fireEvent.click(screen.getByRole("checkbox",{name:"Use a separate master passphrase"}));
  fill("Master passphrase",master);fill("Confirm master passphrase","different passphrase");fill("Passwords","secret");
  fireEvent.click(screen.getByRole("button",{name:"Save and lock"}));
  expect(screen.getByRole("alert")).toHaveTextContent("Confirm the master");expect(request).not.toHaveBeenCalled();
});
it("rejects empty, oversized or overlong lists without truncating or sending them",()=>{
  render(<PasswordHandler snapshot={snapshot} unavailable={false} onSnapshot={vi.fn()} unlock={null}/>);
  fireEvent.click(screen.getByRole("checkbox",{name:"Use a separate master passphrase"}));
  fill("Master passphrase",master);fill("Confirm master passphrase",master);
  for(const text of ["\n\n",Array(101).fill("secret").join("\n"),"x".repeat(4097)]){
    fill("Passwords",text);fireEvent.click(screen.getByRole("button",{name:"Save and lock"}));
    expect(screen.getByRole("alert")).toHaveTextContent("1 to 100 passwords");expect(screen.getByLabelText("Passwords")).toHaveValue(text);
  }
  expect(request).not.toHaveBeenCalled();
});
it("shows only delayed unlock while the list is locked",()=>{
  render(<PasswordHandler snapshot={{...snapshot,passwords_stored:true,policy:{...snapshot.policy,password_handler:{enabled:true,unlock_delay_minutes:30}}}} unavailable={false} onSnapshot={vi.fn()} unlock={<button>Request unlock</button>}/>);
  expect(screen.getByRole("button",{name:"Request unlock"})).toBeInTheDocument();
  expect(screen.queryByLabelText("Master passphrase")).not.toBeInTheDocument();expect(screen.queryByLabelText("Passwords")).not.toBeInTheDocument();
});
it("opens existing entries in the same container and masks actual DOM values after 30 seconds",async()=>{
  vi.useFakeTimers();const accept=vi.fn();request.mockResolvedValue({...snapshot,passwords_stored:true,revealed_passwords:oldEntries});
  render(<PasswordHandler snapshot={{...snapshot,passwords_stored:true}} unavailable={false} onSnapshot={accept} unlock={null}/>);
  fill("Master passphrase",master);await act(async()=>fireEvent.click(screen.getByRole("button",{name:"Open password list"})));
  expect(screen.getByLabelText("Passwords")).toHaveValue("private password");expect(accept.mock.calls[0][0]).not.toHaveProperty("revealed_passwords");
  expect(screen.queryByText("Replace vault contents")).not.toBeInTheDocument();
  act(()=>vi.advanceTimersByTime(30000));expect(screen.getByLabelText("Passwords")).not.toHaveValue("private password");
  expect(screen.getByLabelText("Passwords")).toHaveAttribute("readonly");
  fireEvent.click(screen.getByRole("button",{name:"Show list to edit"}));expect(screen.getByLabelText("Passwords")).toHaveValue("private password");
});
it("preserves old entry titles internally when saving an opened, unchanged list",async()=>{
  request.mockResolvedValue({...snapshot,passwords_stored:true,revealed_passwords:oldEntries});
  render(<PasswordHandler snapshot={{...snapshot,passwords_stored:true}} unavailable={false} onSnapshot={vi.fn()} unlock={null}/>);
  fill("Master passphrase",master);await act(async()=>fireEvent.click(screen.getByRole("button",{name:"Open password list"})));
  fill("Master passphrase",master);fireEvent.click(screen.getByRole("button",{name:"Save and lock"}));
  await waitFor(()=>expect(request).toHaveBeenCalledWith({action:"store_passwords",master_password:master,entries:oldEntries,unlock_delay_minutes:30}));
});
it("prevents accidentally overwriting saved passwords before opening the list",()=>{
  render(<PasswordHandler snapshot={{...snapshot,passwords_stored:true}} unavailable={false} onSnapshot={vi.fn()} unlock={null}/>);
  expect(screen.getByLabelText("Passwords")).toHaveAttribute("readonly");
  expect(screen.getByRole("button",{name:"Save and lock"})).toBeDisabled();
  expect(screen.queryByRole("button",{name:"Lock saved list"})).not.toBeInTheDocument();
});
it("refuses incompatible multiline legacy entries without silently splitting them",async()=>{
  request.mockResolvedValue({...snapshot,passwords_stored:true,revealed_passwords:[{title:"Old entry",password:"two\nlines"}]});
  render(<PasswordHandler snapshot={{...snapshot,passwords_stored:true}} unavailable={false} onSnapshot={vi.fn()} unlock={null}/>);
  fill("Master passphrase",master);fireEvent.click(screen.getByRole("button",{name:"Open password list"}));
  expect(await screen.findByRole("alert")).toHaveTextContent("contents have not been changed");
  expect(screen.getByLabelText("Passwords")).toHaveValue("");expect(request.mock.calls.some(([r])=>r.action==="store_passwords")).toBe(false);
});
it("clears the editor on blur and disables an older service",()=>{
  const props={snapshot,unavailable:false,onSnapshot:vi.fn(),unlock:null};const view=render(<PasswordHandler {...props}/>);
  fireEvent.click(screen.getByRole("checkbox",{name:"Use a separate master passphrase"}));
  fill("Master passphrase",master);fill("Passwords","secret");fireEvent(window,new Event("blur"));
  expect(screen.getByLabelText("Master passphrase")).toHaveValue("");expect(screen.getByLabelText("Passwords")).toHaveValue("");
  view.rerender(<PasswordHandler {...props} snapshot={{...snapshot,password_handler_available:false}}/>);
  expect(screen.getByRole("button",{name:"Save and lock"})).toBeDisabled();
});
it("reports IPC errors and clears the master passphrase",async()=>{
  request.mockRejectedValue(new Error("Wrong master password"));
  render(<PasswordHandler snapshot={{...snapshot,passwords_stored:true}} unavailable={false} onSnapshot={vi.fn()} unlock={null}/>);
  fill("Master passphrase",master);await act(async()=>fireEvent.click(screen.getByRole("button",{name:"Open password list"})));
  expect(screen.getByRole("alert")).toHaveTextContent("Wrong master password");expect(screen.getByLabelText("Master passphrase")).toHaveValue("");
});
it("does not display a pending read after focus is lost",async()=>{
  let finish!:(value:typeof snapshot)=>void;request.mockImplementation(()=>new Promise(resolve=>{finish=resolve;}));
  render(<PasswordHandler snapshot={{...snapshot,passwords_stored:true}} unavailable={false} onSnapshot={vi.fn()} unlock={null}/>);
  fill("Master passphrase",master);fireEvent.click(screen.getByRole("button",{name:"Open password list"}));fireEvent(window,new Event("blur"));
  await act(async()=>finish({...snapshot,passwords_stored:true,revealed_passwords:oldEntries}));
  expect(screen.getByLabelText("Passwords")).toHaveValue("");
});
it("uses the native encrypted keyring by default without exposing a master input",async()=>{
  const keyring=vi.mocked(requestPasswordKeyring);keyring.mockResolvedValue({...snapshot,passwords_stored:true,password_keyring_id:"a".repeat(32)});
  render(<PasswordHandler snapshot={snapshot} unavailable={false} onSnapshot={vi.fn()} unlock={null}/>);
  expect(screen.queryByLabelText("Master passphrase")).not.toBeInTheDocument();
  fill("Passwords","secret one\nsecret two");fireEvent.click(screen.getByRole("button",{name:"Save and lock"}));
  await waitFor(()=>expect(keyring).toHaveBeenCalledWith({action:"store",entries:[{title:"Password 1",password:"secret one"},{title:"Password 2",password:"secret two"}],unlock_delay_minutes:30}));
  expect(request).not.toHaveBeenCalled();
});
it("opens a keyring-backed list and reports unavailable encryption without falling back",async()=>{
  const keyring=vi.mocked(requestPasswordKeyring);keyring.mockRejectedValue(new Error("Encrypted Login keyring required"));
  render(<PasswordHandler snapshot={{...snapshot,passwords_stored:true,password_keyring_id:"a".repeat(32)}} unavailable={false} onSnapshot={vi.fn()} unlock={null}/>);
  fireEvent.click(screen.getByRole("button",{name:"Open password list"}));
  expect(await screen.findByRole("alert")).toHaveTextContent("Encrypted Login keyring required");expect(request).not.toHaveBeenCalled();
  expect(screen.queryByLabelText("Master passphrase")).not.toBeInTheDocument();
});
it("connects a legacy list explicitly using its current master",async()=>{
  vi.mocked(requestPasswordKeyring).mockResolvedValue({...snapshot,passwords_stored:true,password_keyring_id:"b".repeat(32)});
  render(<PasswordHandler snapshot={{...snapshot,passwords_stored:true}} unavailable={false} onSnapshot={vi.fn()} unlock={null}/>);
  fill("Master passphrase",master);fireEvent.click(screen.getByRole("button",{name:"Connect list to Linux keyring"}));
  await waitFor(()=>expect(requestPasswordKeyring).toHaveBeenCalledWith({action:"adopt",master_password:master}));
});
it('shows a bold red master-backup reminder only when Linux keyring is not used',()=>{
 const props={snapshot,unavailable:false,onSnapshot:vi.fn(),unlock:null};const view=render(<PasswordHandler {...props}/>);
 expect(screen.queryByText(/Save your MASTER/)).not.toBeInTheDocument();
 fireEvent.click(screen.getByRole('checkbox',{name:'Use a separate master passphrase'}));
 const reminder=screen.getByText(/Save your MASTER/);expect(reminder.tagName).toBe('STRONG');expect(reminder.parentElement).toHaveClass('master-backup-warning');
 view.rerender(<PasswordHandler {...props} snapshot={{...snapshot,passwords_stored:true,password_keyring_id:'a'.repeat(32)}}/>);
 expect(screen.queryByText(/Save your MASTER/)).not.toBeInTheDocument();
});
