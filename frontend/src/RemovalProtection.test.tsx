import {render,screen} from '@testing-library/react';
import {afterEach,beforeEach,it,expect,vi} from 'vitest';
import {invoke,isTauri} from '@tauri-apps/api/core';
import RemovalProtection from './RemovalProtection';
vi.mock('@tauri-apps/api/core',()=>({invoke:vi.fn(),isTauri:vi.fn()}));
afterEach(()=>vi.restoreAllMocks());
beforeEach(()=>{vi.mocked(isTauri).mockReturnValue(true);vi.mocked(invoke).mockReset();});
it('does not offer removal for a user-owned checkout',async()=>{
 vi.mocked(invoke).mockResolvedValue({ok:true,data:{installed:false,installed_protection_complete:false,phase:'not_installed',remaining_seconds:0}});
 render(<RemovalProtection/>);await screen.findByText(/Status: not_installed/);
 expect(screen.queryByRole('button',{name:'Request removal'})).not.toBeInTheDocument();
});
it('does not activate an incomplete authority-only installation',async()=>{
 vi.mocked(invoke).mockResolvedValue({ok:true,data:{installed:true,installed_protection_complete:false,phase:'protected',remaining_seconds:0}});
 render(<RemovalProtection/>);await screen.findByText(/deployment is incomplete/);
 expect(screen.queryByRole('button',{name:'Request removal'})).not.toBeInTheDocument();
});
it('does not offer confirmation before the authoritative timer expires',async()=>{
 vi.mocked(invoke).mockResolvedValue({ok:true,data:{installed:true,installed_protection_complete:true,phase:'waiting',remaining_seconds:60,request_id:'test'}});
 render(<RemovalProtection/>);expect(await screen.findByRole('button',{name:'Confirm removal authorization'})).toBeDisabled();
 expect(screen.getByText(/Remaining: 00:01:00/)).toBeInTheDocument();
 expect(screen.getAllByRole('button')).toHaveLength(2);
});
it('reports unknown protection status when the authority cannot be reached',async()=>{
 vi.mocked(invoke).mockRejectedValue(new Error('Lifecycle authority unavailable'));
 render(<RemovalProtection/>);
 expect(await screen.findByRole('alert')).toHaveTextContent('Lifecycle authority unavailable');
 expect(screen.getByText(/Do not assume that protection is inactive/)).toBeInTheDocument();
 expect(screen.queryByRole('button',{name:'Request removal'})).not.toBeInTheDocument();
});
it('shows the authoritative chosen delay and administrator continuation after confirmation',async()=>{
 vi.mocked(invoke).mockResolvedValue({ok:true,data:{installed:true,installed_protection_complete:true,phase:'authorized',remaining_seconds:0,request_id:'test',delay_minutes:125}});
 render(<RemovalProtection/>);
 expect(await screen.findByText(/Saved removal delay: 2 hours 5 minutes/)).toBeInTheDocument();
 expect(screen.getByText('sudo /usr/libexec/offgrid/removal-coordinator prepare')).toBeInTheDocument();
 expect(screen.getByRole('button',{name:'Confirm removal authorization'})).toBeDisabled();
});
it('hides countdown actions once preparation has begun',async()=>{
 vi.mocked(invoke).mockResolvedValue({ok:true,data:{installed:true,installed_protection_complete:true,phase:'preparing',remaining_seconds:0,request_id:'test'}});
 render(<RemovalProtection/>);await screen.findByText('Status: preparing');
 expect(screen.queryAllByRole('button')).toHaveLength(0);
});
it('allows an explicit full countdown restart through the authority',async()=>{
 const {fireEvent}=await import('@testing-library/react');
 vi.mocked(invoke).mockResolvedValue({ok:true,data:{installed:true,installed_protection_complete:true,phase:'eligible',remaining_seconds:0,request_id:'test',delay_minutes:125}});
 render(<RemovalProtection/>);
 fireEvent.click(await screen.findByRole('button',{name:'Restart full countdown'}));
 const {waitFor}=await import('@testing-library/react');
 await waitFor(()=>expect(invoke).toHaveBeenLastCalledWith('offgrid_removal_request',{request:{action:'restart_countdown',request_id:'test'}}));
});
it('requires a post-install delay and explicit consent before authenticated activation',async()=>{
 const {fireEvent,waitFor}=await import('@testing-library/react');
 const inactive={installed:true,installed_protection_complete:true,protection_enabled:false,phase:'unprotected',remaining_seconds:0,delay_minutes:null};
 vi.mocked(invoke).mockResolvedValue({ok:true,data:inactive});
 render(<RemovalProtection/>);
 const enable=await screen.findByRole('button',{name:'Enable delayed removal protection'});
 expect(enable).toBeDisabled();
 fireEvent.change(screen.getByLabelText('hours'),{target:{value:'2'}});
 fireEvent.change(screen.getByLabelText('minutes'),{target:{value:'5'}});
 expect(enable).toBeDisabled();
 fireEvent.click(screen.getByRole('checkbox'));
 expect(enable).toBeEnabled();
 vi.mocked(invoke).mockResolvedValue({ok:true,data:{...inactive,protection_enabled:true,phase:'protected',delay_minutes:125}});
 fireEvent.click(enable);
 await waitFor(()=>expect(invoke).toHaveBeenLastCalledWith('offgrid_removal_request',{request:{action:'activate_protection',delay_minutes:125,consent:true}}));
 expect(await screen.findByText(/Saved removal delay: 2 hours 5 minutes/)).toBeInTheDocument();
 expect(screen.queryByRole('button',{name:'Enable delayed removal protection'})).not.toBeInTheDocument();
 expect(screen.getByRole('button',{name:'Request removal'})).toBeEnabled();
});
it('does not claim activation when administrator authentication is cancelled',async()=>{
 const {fireEvent}=await import('@testing-library/react');
 vi.mocked(invoke).mockResolvedValue({ok:true,data:{installed:true,installed_protection_complete:true,protection_enabled:false,phase:'unprotected',remaining_seconds:0}});
 render(<RemovalProtection/>);
 const enable=await screen.findByRole('button',{name:'Enable delayed removal protection'});
 fireEvent.change(screen.getByLabelText('minutes'),{target:{value:'1'}});fireEvent.click(screen.getByRole('checkbox'));
 vi.mocked(invoke).mockRejectedValue(new Error('Administrator authentication was cancelled'));
 fireEvent.click(enable);
 expect(await screen.findByRole('alert')).toHaveTextContent('Administrator authentication was cancelled');
 expect(screen.queryByText(/Saved removal delay/)).not.toBeInTheDocument();
});
it('distinguishes an installed app missing its removal component from a development checkout',async()=>{
 vi.mocked(invoke).mockResolvedValue({ok:true,data:{installed:true,installed_protection_complete:false,phase:'component_missing',remaining_seconds:0}});
 render(<RemovalProtection/>);await screen.findByText(/Status: component_missing/);
 expect(screen.getByText(/deployment is incomplete/)).toBeInTheDocument();
 expect(screen.queryByText(/checkout can still be deleted/)).not.toBeInTheDocument();
});
it('keeps inputs editable during a slow poll and queues activation without losing the click',async()=>{
 const {act,fireEvent,waitFor}=await import('@testing-library/react');
 let poll:(()=>void)|undefined;
 const originalInterval=globalThis.setInterval;
 vi.spyOn(globalThis,'setInterval').mockImplementation(((callback:()=>void,ms:number)=>{if(ms===2000){poll=callback;return 0;}return originalInterval(callback,ms);}) as unknown as typeof setInterval);
 const inactive={installed:true,installed_protection_complete:true,protection_enabled:false,phase:'unprotected',remaining_seconds:0};
 vi.mocked(invoke).mockResolvedValue({ok:true,data:inactive});render(<RemovalProtection/>);
 const button=await screen.findByRole('button',{name:'Enable delayed removal protection'});
 let finish!:(value:unknown)=>void;
 vi.mocked(invoke).mockImplementationOnce(()=>new Promise(resolve=>{finish=resolve;}));
 await act(async()=>poll?.());
 const hours=screen.getByLabelText('hours'),minutes=screen.getByLabelText('minutes');
 expect(hours).toBeEnabled();expect(minutes).toBeEnabled();
 hours.focus();fireEvent.change(hours,{target:{value:''}});
 fireEvent.change(minutes,{target:{value:'5'}});
 expect(hours).toHaveValue(null);expect(minutes).toHaveValue(5);
 expect(button).toBeDisabled();fireEvent.click(screen.getByRole('checkbox'));expect(button).toBeEnabled();
 vi.mocked(invoke).mockResolvedValue({ok:true,data:{...inactive,protection_enabled:true,phase:'protected',delay_minutes:5}});
 fireEvent.click(button);
 expect(invoke).toHaveBeenCalledTimes(2); // Initial read and still-pending poll.
 await act(async()=>finish({ok:true,data:inactive}));
 await waitFor(()=>expect(invoke).toHaveBeenLastCalledWith('offgrid_removal_request',{request:{action:'activate_protection',delay_minutes:5,consent:true}}));
 expect(invoke).toHaveBeenCalledTimes(3);
 expect(await screen.findByText(/Saved removal delay: 0 hours 5 minutes/)).toBeInTheDocument();
});
it('preserves an invalid duration for correction instead of resetting the fields',async()=>{
 const {fireEvent}=await import('@testing-library/react');
 vi.mocked(invoke).mockResolvedValue({ok:true,data:{installed:true,installed_protection_complete:true,protection_enabled:false,phase:'unprotected',remaining_seconds:0}});
 render(<RemovalProtection/>);const button=await screen.findByRole('button',{name:'Enable delayed removal protection'});
 fireEvent.click(screen.getByRole('checkbox'));
 fireEvent.change(screen.getByLabelText('hours'),{target:{value:'24'}});
 fireEvent.change(screen.getByLabelText('minutes'),{target:{value:'1'}});
 expect(screen.getByLabelText('hours')).toHaveValue(24);expect(screen.getByLabelText('minutes')).toHaveValue(1);expect(button).toBeDisabled();
 fireEvent.change(screen.getByLabelText('minutes'),{target:{value:'0'}});expect(button).toBeEnabled();
});
