import {render,screen,fireEvent,within} from '@testing-library/react';
import {it,expect,vi} from 'vitest';
import Workstation from './Workstation';
const app=(id:`app:${string}`,name:string,executable:string)=>({id,name,executable,supported:true,reason:null});
it('groups duplicate launchers so an allowed alias cannot look like a separate blocked app',()=>{
 const change=vi.fn();render(<Workstation value={{enabled:false,allowed_apps:['app:editor-alias.desktop'],unlock_delay_minutes:1}} applications={[app('app:editor.desktop','Editor','/opt/editor'),app('app:editor-alias.desktop','Editor alias','/opt/editor')]} locked={false} unavailable={false} onChange={change} onDelay={vi.fn()}/>);
 fireEvent.click(screen.getByText(/Choose allowed apps/));
 const checkbox=within(screen.getByText('Editor').closest('label')!).getByRole('checkbox');
 expect(checkbox).toBeChecked();expect(screen.queryByText('Editor alias')).not.toBeInTheDocument();
 fireEvent.click(checkbox);expect(change).toHaveBeenCalledWith({enabled:false,allowed_apps:[],unlock_delay_minutes:1});
});
it('shows newly discovered VirtualBox without losing the current selection',()=>{
 const props={value:{enabled:false,allowed_apps:['app:editor.desktop' as const],unlock_delay_minutes:1},locked:false,unavailable:false,onChange:vi.fn(),onDelay:vi.fn()};
 const apps=[app('app:editor.desktop','Editor','/opt/editor')];
 const {rerender}=render(<Workstation {...props} applications={apps}/>);
 rerender(<Workstation {...props} applications={[...apps,app('app:virtualbox.desktop','VirtualBox','/usr/lib/virtualbox/VirtualBox')]}/>);
 expect(within(screen.getByText('Editor').closest('label')!).getByRole('checkbox')).toBeChecked();
 expect(within(screen.getByText('VirtualBox').closest('label')!).getByRole('checkbox')).not.toBeChecked();
});
