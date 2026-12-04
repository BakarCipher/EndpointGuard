"""Ephemeral local API fixture, only launched by Playwright."""
import os
import sys
import tempfile
from pathlib import Path
root=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(root),str(root/'.python-packages')]
state=tempfile.TemporaryDirectory(prefix='endpointguard-browser-')
os.environ['DATABASE_URL']='sqlite:///'+str(Path(state.name)/'browser.db')
os.environ['DEV_ADMIN_EMAIL']='browser-test@example.test'
os.environ['DEV_ADMIN_PASSWORD']=os.environ['BROWSER_TEST_PASSWORD']
os.environ['INITIAL_ADMIN_EMAIL']='bootstrap-test@example.test'
os.environ['INITIAL_ADMIN_PASSWORD']=os.environ['BROWSER_TEST_PASSWORD']
os.environ['APP_ENV']='development'
os.environ['PUBLIC_URL']='http://localhost:5173'
import uvicorn
try:
    uvicorn.run('backend.main:app',host='127.0.0.1',port=18765)
finally:
    from backend.database import engine
    engine.dispose()
    state.cleanup()
