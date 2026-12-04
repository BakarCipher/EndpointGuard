"""Explicit operator-only promotion of an existing, verified account."""
import argparse
import sys
from pathlib import Path
root=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(root),str(root/'.python-packages')]
from dotenv import load_dotenv
load_dotenv(root/'.env')
from sqlalchemy import select
from backend.database import SessionLocal,User,Audit
parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('email');args=parser.parse_args()
with SessionLocal() as db:
    user=db.scalar(select(User).where(User.email==args.email.lower()))
    if not user or not user.verified or user.blocked:raise SystemExit('Account must exist, be verified, and be unblocked')
    user.role='SUPER_ADMIN';db.add(Audit(actor='local-operator',action='promote administrator',detail=user.email));db.commit()
print('Verified account promoted to SUPER_ADMIN; action recorded in audit log.')
