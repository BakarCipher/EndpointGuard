import {useState, type FormEvent} from 'react';
import {ShieldCheck,ArrowRight,Eye,EyeOff} from 'lucide-react';
import {api,setCsrf,type User} from './api';
import {Brand,Button} from './ui';

export function ChangePassword({email,onChanged}:{email:string;onChanged:(result:{user:User;csrf:string})=>void}){
 const [busy,setBusy]=useState(false),[error,setError]=useState(''),[show,setShow]=useState(false);
 async function submit(event:FormEvent<HTMLFormElement>){
  event.preventDefault();setError('');
  const values=Object.fromEntries(new FormData(event.currentTarget));
  if(values.new_password!==values.confirm_password){setError('New passwords must match.');return}
  setBusy(true);
  try{
   const result=await api<{user:User;csrf:string}>('/auth/change-password','POST',{current_password:values.current_password,new_password:values.new_password});
   setCsrf(result.csrf);onChanged(result);
  }catch(e){setError(e instanceof Error?e.message:'Unable to update password.')}finally{setBusy(false)}
 }
 return <div className="auth-page"><aside><Brand/><div className="auth-story"><ShieldCheck size={48}/><h1>Your workspace.<br/><em>Your credentials.</em></h1><p>Set a private password to complete administrator setup.</p></div><small>Monitor. Detect. Investigate. Protect.</small></aside><main><div className="auth-form"><div className="auth-lock"><ShieldCheck size={25}/></div><small>FIRST SIGN-IN · ADMINISTRATOR SETUP</small><h1>Change your initial password</h1><p>Signed in as {email}. Create a new password before accessing the workspace.</p><form onSubmit={submit}><label>Current password<input type={show?'text':'password'} name="current_password" autoComplete="current-password" maxLength={128} required/></label><label>New password<input type={show?'text':'password'} name="new_password" autoComplete="new-password" minLength={12} maxLength={128} required/></label><label>Confirm new password<input type={show?'text':'password'} name="confirm_password" autoComplete="new-password" minLength={12} maxLength={128} required/></label><Button type="button" className="ghost" aria-pressed={show} onClick={()=>setShow(!show)}>{show?<EyeOff size={16}/>:<Eye size={16}/>} {show?'Hide passwords':'Show passwords'}</Button>{error&&<p className="error" role="alert">{error}</p>}<Button type="submit" disabled={busy}>{busy?'Updating password…':'Save password and continue'}<ArrowRight size={16}/></Button></form><p className="form-bottom">At least 12 characters. Must differ from the initial password.</p><Button className="secondary" onClick={async()=>{await api('/auth/logout','POST');window.location.assign('/login')}}>Sign out</Button></div></main></div>
}
