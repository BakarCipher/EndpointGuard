import {defineConfig} from '@playwright/test';
import {randomBytes} from 'node:crypto';
process.env.BROWSER_TEST_PASSWORD??=randomBytes(24).toString('hex');
export default defineConfig({testDir:'tests/browser',workers:1,use:{baseURL:'http://localhost:5173',headless:true},webServer:[
 {command:'python scripts/browser_server.py',url:'http://127.0.0.1:18765/docs',reuseExistingServer:false,env:{BROWSER_TEST_PASSWORD:process.env.BROWSER_TEST_PASSWORD}},
 {command:'npm run dev -- --host localhost',url:'http://localhost:5173',reuseExistingServer:false,env:{API_PROXY_TARGET:'http://127.0.0.1:18765'}}
],reporter:'list'});
