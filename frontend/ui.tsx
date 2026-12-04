import type {ButtonHTMLAttributes,ReactNode} from 'react';
import {Slot} from '@radix-ui/react-slot';
import {clsx} from 'clsx';
import {twMerge} from 'tailwind-merge';
import {ShieldCheck,Database} from 'lucide-react';
export function cn(...inputs:Parameters<typeof clsx>){return twMerge(clsx(inputs))}
// shadcn/ui composition pattern: Radix Slot, class merging and semantic native controls.
export function Button({className,asChild=false,...props}:ButtonHTMLAttributes<HTMLButtonElement>&{asChild?:boolean}){const Comp=asChild?Slot:'button';return <Comp className={cn('button',className)} {...props}/>}
export function Brand(){return <div className="brand"><span className="brand-icon"><ShieldCheck size={23}/></span><div><b>BAKARCIPHER</b><span>ENDPOINTGUARD</span></div></div>}
export function Badge({children,tone=''}:{children:ReactNode;tone?:string}){return <span className={cn('badge',tone.toLowerCase().replaceAll(' ','-'))}>{children}</span>}
export function Empty({title='No observations yet',text='Enroll an authorized endpoint to start collecting real telemetry.'}:{title?:string;text?:string}){return <div className="empty"><Database size={30}/><h3>{title}</h3><p>{text}</p></div>}
export function Panel({title,eyebrow,children,action,className}:{title:string;eyebrow?:string;children:ReactNode;action?:ReactNode;className?:string}){return <section className={cn('panel',className)}><div className="panel-heading"><div>{eyebrow&&<small>{eyebrow}</small>}<h2>{title}</h2></div>{action}</div>{children}</section>}
export function Json({value}:{value:unknown}){return <pre>{JSON.stringify(value,null,2)}</pre>}
