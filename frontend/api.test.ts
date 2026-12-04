import {describe,it,expect,vi,afterEach} from 'vitest';
import {api,setCsrf} from './api';
describe('API transport',()=>{
 afterEach(()=>vi.unstubAllGlobals());
 it('sends the session CSRF token on mutations',async()=>{const fetch=vi.fn().mockResolvedValue({ok:true,json:async()=>({ok:true})});vi.stubGlobal('fetch',fetch);setCsrf('test-csrf');await api('/alerts/1','PATCH',{status:'Resolved'});expect(fetch).toHaveBeenCalledWith('/api/alerts/1',expect.objectContaining({credentials:'same-origin',headers:expect.objectContaining({'X-CSRF-Token':'test-csrf'})}));});
 it('surfaces authorization failures',async()=>{vi.stubGlobal('fetch',vi.fn().mockResolvedValue({ok:false,json:async()=>({detail:'Insufficient permissions'})}));await expect(api('/users')).rejects.toThrow('Insufficient permissions');});
});
