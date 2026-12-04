export let csrf = '';
export function setCsrf(value:string){csrf=value}
export async function api<T=any>(path:string,method='GET',body?:unknown):Promise<T>{
 const r=await fetch('/api'+path,{method,credentials:'same-origin',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:body===undefined?undefined:JSON.stringify(body)});
 if(!r.ok){const e=await r.json().catch(()=>({detail:r.statusText}));throw new Error(typeof e.detail==='string'?e.detail:JSON.stringify(e.detail))}return r.json();
}
export type User={id:number;email:string;role:string;verified:boolean;blocked:boolean;must_change_password:boolean};
export type Endpoint={id:number;hostname:string;os:string;version:string;ip:string;status:string;last_seen:string|null;health:Record<string,number>};
export type SecurityEvent={id:number;endpoint_id:number;kind:string;time:string;data:Record<string,any>};
export type Alert={id:number;endpoint_id:number;title:string;severity:string;status:string;time:string;assigned_to:number|null;confidence:string;evidence:number[]};
export function time(value:string|null){return value?new Date(value+'Z').toLocaleString():'Never observed'}
