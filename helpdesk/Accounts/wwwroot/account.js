'use strict';
const el = id => document.getElementById(id);
const text = (id, msg) => { el(id).textContent = msg; };
if (location.protocol === 'https:') {
  document.querySelector('footer').firstChild.textContent='Account pilot · Private HTTPS';
}
async function api(route, body) {
  const res = await fetch('/account/' + route, {
    method: body ? 'POST' : 'GET',
    credentials: 'same-origin', cache: 'no-store', redirect: 'error',
    headers: {'X-Helpdesk':'1','Content-Type':'application/json'},
    body: body ? JSON.stringify(body) : undefined
  });
  if (!res.ok) throw new Error(String(res.status));
  if (res.status !== 204 && res.status !== 202) return res.json();
}
let initial = false;
let polling = 0;
const clearPrivate = () => {
  clearTimeout(polling);
  el('desk').hidden = true;
  for (const id of ['devices','events','owner','noticeDesk']) el(id).replaceChildren();
};
function line(tag, value) {
  const node = document.createElement(tag);
  node.textContent = value;
  return node;
}
async function refresh() {
  const state = await api('me');
  clearPrivate();
  el('gate').hidden = !!state.name;
  if (!state.name) {
    initial = !state.signIn;
    el('first').hidden = !initial;
    text('title',initial ? 'Set up your account' : 'Welcome back');
    text('intro',initial ? 'Create your Helpdesk sign-in once. A passkey verifies you without a shared password.' : 'Sign in to manage which computers you can support unattended.');
    text('method',initial ? 'Create a passkey for Dave' : 'Sign in with a passkey');
    text('go',initial ? 'Create my account' : 'Sign in');
    el('go').disabled = false;
    return;
  }
  el('desk').hidden = false;
  text('owner','Signed in · ' + state.name);
  if(state.canVisit) {
    text('scope','Connect through the office relay using your passkey. Visits end when your 15-minute sign-in expires.');
    text('foot','End visit keeps your grant. Revoke access also blocks future visits.');
  }
  if (!state.devices.length) {
    const empty = line('div','No computers enrolled yet. Checking for newly verified computers every five seconds.');
    empty.className='empty';
    el('devices').append(empty);
  }
  for (const d of state.devices) {
    const row = document.createElement('div');
    row.className='row';
    const name = line('strong',d.label);
    name.append(line('small',d.enabled ? 'Granted' : 'Off'));
    const btn = line('button',d.enabled ? 'Revoke access' : 'Grant Easy Access');
    if(d.enabled)btn.className='quiet';
    btn.onclick=async()=>{
      btn.disabled=true;
      try {
        await api('grant',{receiver:d.receiver,generation:d.generation,enable:!d.enabled});
        await refresh();
      } catch {
        await refresh().catch(clearPrivate);
        text('noticeDesk','No change confirmed. Review the current assignment.');
      }
    };
    row.append(name,btn);
    el('devices').append(row);
    if(state.canVisit && d.enabled) {
      const running = !!state.visit && state.visit !== 'Ended';
      const connect = line('button',running ? 'End visit' : 'Connect to ' + d.label);
      connect.className='connect';
      const status=line('small',running ? state.visit : 'Office relay · Passkey sign-in');
      status.setAttribute('role','status');
      connect.onclick=async()=>{
        connect.disabled=true;
        clearTimeout(polling);
        try {
          await api(running?'end':'visit',running ? {} :
            {receiver:d.receiver,generation:d.generation,enable:true});
          await refresh();
        } catch {
          await refresh().catch(clearPrivate);
          text('noticeDesk','Visit unavailable. Check the activity list before trying again.');
        }
      };
      el('devices').append(connect,status);
    }
  }
  for(const event of state.events) {
    const row=line('li',event.action);
    row.append(line('small',new Date(event.at).toLocaleString()));
    el('events').append(row);
  }
  polling = setTimeout(() => refresh().catch(clearPrivate),
    state.canVisit ? (state.visit ? 2500 : 15000) : state.devices.length ? 60000 : 5000);
}
el('go').onclick=async()=>{
  el('go').disabled=true;
  try {
    text('status','');
    if(!window.PublicKeyCredential?.parseCreationOptionsFromJSON) throw new Error('unsupported');
    const setup=initial;
    const opts=await api(setup?'setup':'signin',setup?{code:el('code').value.trim()}:{});
    el('code').value='';
    const cred=setup ?
      await navigator.credentials.create({publicKey:PublicKeyCredential.parseCreationOptionsFromJSON(opts)}) :
      await navigator.credentials.get({publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(opts)});
    await api('verify',{data:JSON.stringify(cred.toJSON())});
    await refresh();
  } catch(e) {
    el('code').value='';
    text('status',e.message==='unsupported'?'Open this page in an up-to-date version of Edge or Chrome.':
        e.name==='NotAllowedError'?'Passkey prompt closed. No sign-in completed.':
        e.message==='429'?'Wait one minute before trying again.':'Couldn’t verify this sign-in. Check the setup window and try again.');
  } finally {el('go').disabled=false;}
};
el('logout').onclick=async()=>{
  try {await api('signout',{}); await refresh();}
  catch {text('noticeDesk','Sign-out could not be confirmed. Close the pilot window.');}
};
refresh().catch(()=>text('status','Cannot reach the local account service.'));
