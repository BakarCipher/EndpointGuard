import {test,expect} from '@playwright/test';
import {mkdirSync,writeFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {spawnSync} from 'node:child_process';
test('initial administrator must change the bootstrap password',async({page})=>{
 await page.goto('/login');await page.getByLabel('Email address').fill('bootstrap-test@example.test');await page.getByLabel('Password',{exact:true}).fill(process.env.BROWSER_TEST_PASSWORD!);
 await page.getByRole('button',{name:'Sign in securely'}).click();await expect(page.getByRole('heading',{name:'Change your initial password'})).toBeVisible();
 expect((await page.request.get('/api/users')).status()).toBe(403);
 await page.goto('/overview');await expect(page.getByRole('heading',{name:'Change your initial password'})).toBeVisible();
 await page.getByLabel('Current password',{exact:true}).fill(process.env.BROWSER_TEST_PASSWORD!);
 await page.getByLabel('New password',{exact:true}).fill(process.env.BROWSER_TEST_PASSWORD!+'-changed');
 await page.getByLabel('Confirm new password',{exact:true}).fill(process.env.BROWSER_TEST_PASSWORD!+'-changed');
 await page.getByRole('button',{name:'Save password and continue'}).click();await expect(page.getByRole('heading',{name:'SOC overview.'})).toBeVisible();
 expect((await page.request.get('/api/users')).status()).toBe(200);
});
test('public navigation and responsive authentication',async({page})=>{
 await page.goto('/');await expect(page.getByRole('heading',{name:/Endpoint security/})).toBeVisible();
 await page.getByRole('link',{name:'Sign in',exact:true}).click();await expect(page.getByRole('heading',{name:'Welcome back.'})).toBeVisible();
 await page.setViewportSize({width:390,height:844});await expect(page.getByLabel('Email address')).toBeVisible();
 await page.getByRole('button',{name:'Show password'}).click();await expect(page.getByLabel('Password',{exact:true})).toHaveAttribute('type','text');
 await page.getByRole('link',{name:'Create an account'}).click();await expect(page.getByRole('heading',{name:'Create your account'})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth)).toBeTruthy();
});
test('signed-in operations navigate without fabricated data',async({page})=>{
 const errors:string[]=[];page.on('pageerror',e=>errors.push(e.message));
 await page.goto('/login');await page.getByLabel('Email address').fill('browser-test@example.test');await page.getByLabel('Password',{exact:true}).fill(process.env.BROWSER_TEST_PASSWORD!);
 await page.getByRole('button',{name:'Sign in securely'}).click();await expect(page.getByRole('heading',{name:'SOC overview.'})).toBeVisible();
 await expect(page.getByText('No endpoints enrolled')).toBeVisible();
 await page.screenshot({path:'test-results/overview-desktop.png',fullPage:true});
 for(const [label,heading] of [['Endpoints','Endpoints.'],['Live Telemetry','Live telemetry.'],['Process Explorer','Process explorer.'],['File Integrity','File integrity.'],['Detection Rules','Detection rules.'],['Security Alerts','Security alerts.'],['Investigation Center','Investigation center.'],['Endpoint Timeline','Endpoint timeline.'],['Threat Intelligence','Threat intelligence.'],['Reports','Reports.'],['Agent Management','Agent management.'],['Settings','Settings.'],['User Management','User management.'],['Staff Management','Staff management.'],['System Health','System health.'],['Audit Logs','Audit logs.']]){
  await page.getByRole('link',{name:label,exact:true}).click();await expect(page.getByRole('heading',{name:heading,exact:true})).toBeVisible();
 }
 await page.setViewportSize({width:390,height:844});await page.getByRole('button',{name:'Toggle navigation'}).click();await page.getByRole('link',{name:'SOC Overview',exact:true}).click();await expect(page.getByRole('heading',{name:'SOC overview.'})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBeTruthy();
 await page.screenshot({path:'test-results/overview-mobile.png',fullPage:true});
 // Real local agent, confined to an explicitly created test directory.
 const me=await (await page.request.get('/api/auth/me')).json();
 const headers={'origin':'http://localhost:5173','x-csrf-token':me.csrf};
 const enrollment=await (await page.request.post('/api/enrollment-tokens',{headers})).json();
 const watch=resolve('test-results/authorized-watch');mkdirSync(watch,{recursive:true});writeFileSync(resolve(watch,'policy.txt'),'baseline');
 const config=resolve('test-results/agent-config.json');writeFileSync(config,JSON.stringify({server:'http://127.0.0.1:18765',allow_local_http:true,state_dir:resolve('test-results/agent-state'),watch_directories:[watch],max_processes:10,max_connections:5,collect_os_logs:false}));
 const runAgent=(enroll=false)=>spawnSync('python',['run.py','agent','--config',config,...(enroll?['--enroll']:[]),'--once'],{env:{...process.env,ENDPOINTGUARD_ENROLLMENT_TOKEN:enrollment.token},encoding:'utf8',timeout:30000});
 const first=runAgent(true);expect(first.status,first.stderr).toBe(0);
 writeFileSync(resolve(watch,'policy.txt'),'approved test modification');
 const second=runAgent();expect(second.status,second.stderr).toBe(0);
 const endpoints=await (await page.request.get('/api/endpoints')).json();expect(endpoints).toHaveLength(1);expect(endpoints[0].status).toBe('Online');
 const alerts=await (await page.request.get('/api/alerts')).json();expect(alerts.some((a:any)=>a.title==='Protected file changed')).toBeTruthy();
 await page.setViewportSize({width:1440,height:1100});await page.reload();await expect(page.getByText('Protected file changed',{exact:true})).toBeVisible();
 await page.screenshot({path:'test-results/overview-real-telemetry.png',fullPage:true});
 const report=await page.request.get('/api/reports/export?format=pdf');expect(report.status()).toBe(200);expect((await report.body()).subarray(0,4).toString()).toBe('%PDF');
 await page.getByRole('button',{name:'Sign out',exact:true}).click();await expect(page.getByRole('heading',{name:'Welcome back.'})).toBeVisible();
 expect((await page.request.get('/api/endpoints')).status()).toBe(401);
 expect(errors).toEqual([]);
});
