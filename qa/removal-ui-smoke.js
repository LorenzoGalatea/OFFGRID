// Disposable WebKitGTK fixture. Removal IPC is a QA-only Rust stub, never root.
(async()=>{
 const assert=(condition,message)=>{if(!condition)throw new Error(message);};
 const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
 const wait=async condition=>{const end=Date.now()+10000;while(!condition()){assert(Date.now()<end,'Timed out waiting for UI');await pause(20);}};
 const button=name=>[...document.querySelectorAll('button')].find(el=>el.textContent.trim()===name||(el.matches('.nav-item')&&el.textContent.trim().endsWith(name)));
 const setValue=(input,value)=>{Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(input,value);input.dispatchEvent(new Event('input',{bubbles:true}));input.dispatchEvent(new Event('change',{bubbles:true}));};
 try{
  await wait(()=>document.body.textContent.includes('Service connected'));
  const explanation=[...document.querySelectorAll('h2')].find(el=>el.textContent==='How blocking and unlocking work')?.closest('section').querySelector('p > strong');
  assert(explanation&&explanation.textContent.split('.').filter(s=>s.trim()).length<=5,'Bold Overview guide missing/too long');
  button('Settings').click();await wait(()=>document.querySelector('legend')?.textContent==='Removal delay');
  const [hours,minutes]=document.querySelectorAll('.delay-fields input');hours.scrollIntoView({block:'center'});hours.focus();
  const box=hours.getBoundingClientRect();assert(document.elementFromPoint(box.x+box.width/2,box.y+box.height/2)===hours,'Hours input is covered');
  const end=Date.now()+2800;while(Date.now()<end){assert(!hours.matches(':disabled')&&!minutes.matches(':disabled'),'Polling disabled the fields');assert(document.activeElement===hours,'Polling stole focus');await pause(30);}
  setValue(hours,'1');setValue(minutes,'5');document.querySelector('.toggle-label input').click();
  await wait(()=>button('Enable delayed removal protection')&&!button('Enable delayed removal protection').disabled);
  button('Enable delayed removal protection').click();
  await wait(()=>document.body.textContent.includes('Saved removal delay: 1 hours 5 minutes'));
  button('Password handler').click();await wait(()=>document.querySelector('.password-handler'));
  document.querySelector('.password-handler input[type=checkbox]').click();await wait(()=>document.querySelector('.master-backup-warning strong'));
  const warning=document.querySelector('.master-backup-warning');assert(getComputedStyle(warning).color==='rgb(180, 35, 24)','Master warning is not red');assert(Number(getComputedStyle(warning.querySelector('strong')).fontWeight)>=700,'Master warning is not bold');
  location.assign('offgrid-smoke://pass/?detail='+encodeURIComponent('WebKitGTK: editable focused fields through slow polling; queued activation; bold red master reminder; Overview guide. No real protection activated.'));
 }catch(e){location.assign('offgrid-smoke://fail/?detail='+encodeURIComponent(String(e)));}
})();
