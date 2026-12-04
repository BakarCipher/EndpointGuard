"""Run local Python commands with optional workspace dependencies and .env support."""
import os
import runpy
import sys
from pathlib import Path
root=Path(__file__).resolve().parent
sys.path.insert(0,str(root/'.python-packages'))
from dotenv import load_dotenv
load_dotenv(root/'.env')
if len(sys.argv)<2: raise SystemExit('Usage: python run.py backend | agent | migrate | test')
command=sys.argv.pop(1)
if command=='backend':
    import uvicorn
    uvicorn.run('backend.main:app',host='127.0.0.1',port=int(os.getenv('API_PORT','8000')),access_log=False)
elif command=='agent':
    from agent.endpointguard import main
    main()
elif command=='migrate':
    from alembic.config import Config
    from alembic import command as migration
    migration.upgrade(Config(str(root/'alembic.ini')),'head')
elif command=='test':
    import pytest
    raise SystemExit(pytest.main(['tests/test_platform.py','tests/test_agent.py',*sys.argv[1:]]))
else: raise SystemExit('Unknown command')
