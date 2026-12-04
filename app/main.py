from __future__ import annotations
import os, json, uuid, hmac, hashlib, secrets
from pathlib import Path
from typing import Optional
import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Request, Response, HTTPException, Depends, UploadFile, File, Form
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware

DATABASE_URL=os.environ["DATABASE_URL"]
SECRET=os.getenv("ZED_SECRET_KEY","")
if len(SECRET)<32: raise RuntimeError("ZED_SECRET_KEY must be at least 32 characters.")
UPLOAD_DIR=Path(os.getenv("UPLOAD_DIR","/app/uploads")); UPLOAD_DIR.mkdir(parents=True,exist_ok=True)
MAX_UPLOAD=30*1024*1024
STATIC=Path(__file__).parent/"static"
app=FastAPI(title="ZED International",version="0.1.0",docs_url=None,redoc_url=None)
app.add_middleware(CORSMiddleware,allow_origins=[x.strip() for x in os.getenv("CORS_ORIGINS","").split(",") if x.strip()],allow_credentials=True,allow_methods=["GET","POST","PATCH","OPTIONS"],allow_headers=["Content-Type"])
app.mount("/static",StaticFiles(directory=STATIC),name="static")

SCHEMA=[
"""CREATE TABLE IF NOT EXISTS users(id BIGSERIAL PRIMARY KEY,role TEXT NOT NULL CHECK(role IN ('customer','team','management')),name TEXT NOT NULL,email TEXT NOT NULL,password_hash TEXT NOT NULL,phone TEXT DEFAULT '',country TEXT DEFAULT '',city TEXT DEFAULT '',passport_no TEXT DEFAULT '',photo_path TEXT DEFAULT '',bio TEXT DEFAULT '',cv_path TEXT DEFAULT '',assigned_employee_id BIGINT REFERENCES users(id),active BOOLEAN NOT NULL DEFAULT TRUE,completed_services INTEGER NOT NULL DEFAULT 0,created_at TIMESTAMPTZ NOT NULL DEFAULT now())""",
"CREATE UNIQUE INDEX IF NOT EXISTS users_email_lower_uq ON users(lower(email))",
"CREATE INDEX IF NOT EXISTS users_assigned_idx ON users(assigned_employee_id,role)",
"""CREATE TABLE IF NOT EXISTS services(id BIGSERIAL PRIMARY KEY,name_ar TEXT NOT NULL,name_en TEXT NOT NULL,category TEXT NOT NULL DEFAULT 'visa',country TEXT DEFAULT '',description_ar TEXT DEFAULT '',description_en TEXT DEFAULT '',currency TEXT NOT NULL DEFAULT 'EGP',price NUMERIC(12,2),active BOOLEAN NOT NULL DEFAULT TRUE,requirements JSONB NOT NULL DEFAULT '[]'::jsonb,created_at TIMESTAMPTZ NOT NULL DEFAULT now())""",
"""CREATE TABLE IF NOT EXISTS applications(id BIGSERIAL PRIMARY KEY,customer_id BIGINT NOT NULL REFERENCES users(id),service_id BIGINT NOT NULL REFERENCES services(id),assigned_to BIGINT REFERENCES users(id),status TEXT NOT NULL DEFAULT 'payment_pending',stage TEXT NOT NULL DEFAULT 'Payment pending',amount NUMERIC(12,2) NOT NULL DEFAULT 0,currency TEXT NOT NULL DEFAULT 'EGP',appointment_booked BOOLEAN NOT NULL DEFAULT FALSE,appointment_date DATE,appointment_time TEXT DEFAULT '',appointment_location TEXT DEFAULT '',appointment_reference TEXT DEFAULT '',appointment_notes TEXT DEFAULT '',created_at TIMESTAMPTZ NOT NULL DEFAULT now(),updated_at TIMESTAMPTZ NOT NULL DEFAULT now())""",
"CREATE INDEX IF NOT EXISTS applications_customer_idx ON applications(customer_id)",
"CREATE INDEX IF NOT EXISTS applications_assignee_idx ON applications(assigned_to)",
"""CREATE TABLE IF NOT EXISTS invoices(id BIGSERIAL PRIMARY KEY,invoice_no TEXT UNIQUE NOT NULL,customer_id BIGINT NOT NULL REFERENCES users(id),application_id BIGINT REFERENCES applications(id),currency TEXT NOT NULL DEFAULT 'EGP',items JSONB NOT NULL DEFAULT '[]'::jsonb,total NUMERIC(12,2) NOT NULL,paid NUMERIC(12,2) NOT NULL DEFAULT 0,status TEXT NOT NULL DEFAULT 'unpaid',created_at TIMESTAMPTZ NOT NULL DEFAULT now())""",
"""CREATE TABLE IF NOT EXISTS payments(id BIGSERIAL PRIMARY KEY,invoice_id BIGINT REFERENCES invoices(id),customer_id BIGINT NOT NULL REFERENCES users(id),amount NUMERIC(12,2) NOT NULL,currency TEXT NOT NULL DEFAULT 'EGP',method TEXT NOT NULL,receipt_path TEXT DEFAULT '',status TEXT NOT NULL DEFAULT 'pending',note TEXT DEFAULT '',recorded_by BIGINT REFERENCES users(id),verified_by BIGINT REFERENCES users(id),created_at TIMESTAMPTZ NOT NULL DEFAULT now(),verified_at TIMESTAMPTZ)""",
"""CREATE TABLE IF NOT EXISTS refunds(id BIGSERIAL PRIMARY KEY,application_id BIGINT NOT NULL REFERENCES applications(id),customer_id BIGINT NOT NULL REFERENCES users(id),amount NUMERIC(12,2) NOT NULL,currency TEXT NOT NULL,reason TEXT DEFAULT '',status TEXT NOT NULL DEFAULT 'pending',decision_reason TEXT DEFAULT '',decided_by BIGINT REFERENCES users(id),created_at TIMESTAMPTZ NOT NULL DEFAULT now(),updated_at TIMESTAMPTZ NOT NULL DEFAULT now())""",
"""CREATE TABLE IF NOT EXISTS documents(id BIGSERIAL PRIMARY KEY,customer_id BIGINT NOT NULL REFERENCES users(id),application_id BIGINT REFERENCES applications(id),filename TEXT NOT NULL,stored_name TEXT NOT NULL UNIQUE,mime_type TEXT NOT NULL,size_bytes BIGINT NOT NULL,document_type TEXT DEFAULT 'Other',expires_at DATE,status TEXT NOT NULL DEFAULT 'under_review',review_note TEXT DEFAULT '',uploaded_by BIGINT REFERENCES users(id),created_at TIMESTAMPTZ NOT NULL DEFAULT now())""",
"""CREATE TABLE IF NOT EXISTS tasks(id BIGSERIAL PRIMARY KEY,title TEXT NOT NULL,description TEXT DEFAULT '',assignee_id BIGINT NOT NULL REFERENCES users(id),created_by BIGINT NOT NULL REFERENCES users(id),customer_id BIGINT REFERENCES users(id),application_id BIGINT REFERENCES applications(id),due_date DATE,priority TEXT NOT NULL DEFAULT 'normal',status TEXT NOT NULL DEFAULT 'todo',transfer_to BIGINT REFERENCES users(id),transfer_status TEXT DEFAULT '',created_at TIMESTAMPTZ NOT NULL DEFAULT now(),updated_at TIMESTAMPTZ NOT NULL DEFAULT now())""",
"""CREATE TABLE IF NOT EXISTS messages(id BIGSERIAL PRIMARY KEY,conversation_key TEXT NOT NULL,sender_id BIGINT NOT NULL REFERENCES users(id),body TEXT DEFAULT '',attachment_path TEXT DEFAULT '',attachment_name TEXT DEFAULT '',kind TEXT NOT NULL DEFAULT 'text',created_at TIMESTAMPTZ NOT NULL DEFAULT now())""",
"CREATE INDEX IF NOT EXISTS messages_conversation_idx ON messages(conversation_key,id)",
"""CREATE TABLE IF NOT EXISTS notifications(id BIGSERIAL PRIMARY KEY,user_id BIGINT NOT NULL REFERENCES users(id),title TEXT NOT NULL,body TEXT DEFAULT '',kind TEXT DEFAULT 'info',read_at TIMESTAMPTZ,created_at TIMESTAMPTZ NOT NULL DEFAULT now())""",
"""CREATE TABLE IF NOT EXISTS sessions(id BIGSERIAL PRIMARY KEY,user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,token_hash TEXT NOT NULL UNIQUE,expires_at TIMESTAMPTZ NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT now())""",
"CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL)",
"""CREATE TABLE IF NOT EXISTS audit_logs(id BIGSERIAL PRIMARY KEY,actor_id BIGINT REFERENCES users(id),action TEXT NOT NULL,entity_type TEXT NOT NULL,entity_id TEXT DEFAULT '',details JSONB NOT NULL DEFAULT '{}'::jsonb,created_at TIMESTAMPTZ NOT NULL DEFAULT now())""",
"""CREATE TABLE IF NOT EXISTS announcements(id BIGSERIAL PRIMARY KEY,title TEXT NOT NULL,body TEXT NOT NULL,created_by BIGINT NOT NULL REFERENCES users(id),created_at TIMESTAMPTZ NOT NULL DEFAULT now())"""
]
def db():
    d=DATABASE_URL
    if d.startswith("postgres://"): d="postgresql://"+d[11:]
    if "sslmode=" not in d: d+=("&" if "?" in d else "?")+"sslmode=require"
    return psycopg.connect(d,row_factory=dict_row,connect_timeout=15)
def sql(s,p=(),one=False,all=False):
    with db() as c:
        with c.cursor() as cur:
            cur.execute(s,p)
            if one:return cur.fetchone()
            if all:return cur.fetchall()
            return cur.rowcount
def pw_hash(p):
    salt=secrets.token_hex(16); dig=hashlib.pbkdf2_hmac("sha256",p.encode(),salt.encode(),310000).hex()
    return "pbkdf2_sha256$310000$"+salt+"$"+dig
def pw_ok(p,encoded):
    try:
        a,n,s,d=encoded.split("$")
        return a=="pbkdf2_sha256" and hmac.compare_digest(hashlib.pbkdf2_hmac("sha256",p.encode(),s.encode(),int(n)).hex(),d)
    except Exception:return False
def tokhash(t):return hashlib.sha256(t.encode()).hexdigest()
def audit(u,action,kind,eid="",details=None):
    sql("INSERT INTO audit_logs(actor_id,action,entity_type,entity_id,details) VALUES(%s,%s,%s,%s,%s::jsonb)",(u["id"] if u else None,action,kind,str(eid),json.dumps(details or {})))
def notify(uid,title,body=""):sql("INSERT INTO notifications(user_id,title,body) VALUES(%s,%s,%s)",(uid,title,body))
def current(req:Request):
    t=req.cookies.get("zed_session")
    if not t:raise HTTPException(401,"Please sign in.")
    u=sql("""SELECT u.id,u.role,u.name,u.email,u.phone,u.country,u.city,u.photo_path,u.bio,u.completed_services,u.assigned_employee_id
             FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=%s AND s.expires_at>now() AND u.active=TRUE""",(tokhash(t),),one=True)
    if not u:raise HTTPException(401,"Session expired.")
    return dict(u)
def require(*roles):
    def dep(u=Depends(current)):
        if u["role"] not in roles:raise HTTPException(403,"Permission denied.")
        return u
    return dep
def customer_access(u,cid):
    if u["role"]=="management" or (u["role"]=="customer" and u["id"]==cid):return
    row=sql("SELECT assigned_employee_id FROM users WHERE id=%s AND role='customer'",(cid,),one=True)
    if u["role"]=="team" and row and row["assigned_employee_id"]==u["id"]:return
    raise HTTPException(403,"You cannot access this customer.")
def app_access(u,aid):
    a=sql("SELECT * FROM applications WHERE id=%s",(aid,),one=True)
    if not a:raise HTTPException(404,"Application not found.")
    if u["role"]=="management" or (u["role"]=="customer" and u["id"]==a["customer_id"]) or (u["role"]=="team" and u["id"]==a["assigned_to"]):return dict(a)
    raise HTTPException(403,"You cannot access this application.")
def assign_customer():
    with db() as c:
        with c.cursor() as cur:
            cur.execute("SELECT id FROM users WHERE role='team' AND active=TRUE ORDER BY lower(name),id");pool=cur.fetchall()
            if not pool:return None
            cur.execute("SELECT value FROM settings WHERE key='allocation_counter' FOR UPDATE");r=cur.fetchone();n=int(r["value"]) if r else 0
            cur.execute("INSERT INTO settings(key,value) VALUES('allocation_counter',%s) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",(str(n+1),))
            return pool[n%len(pool)]["id"]
def init_db():
    with db() as c:
        with c.cursor() as cur:
            for s in SCHEMA:cur.execute(s)
            for k,v in {"allocation_counter":"0","max_upload_mb":"30","backup_retention_days":"30"}.items():
                cur.execute("INSERT INTO settings(key,value) VALUES(%s,%s) ON CONFLICT(key) DO NOTHING",(k,v))
            email=os.getenv("ZED_ADMIN_EMAIL","admin@zed-international.com").lower()
            cur.execute("SELECT id FROM users WHERE lower(email)=lower(%s)",(email,))
            if not cur.fetchone():
                password=os.getenv("ZED_ADMIN_PASSWORD","")
                if len(password)<16:raise RuntimeError("Set ZED_ADMIN_PASSWORD (minimum 16 characters).")
                cur.execute("INSERT INTO users(role,name,email,password_hash) VALUES('management','ZED Administrator',%s,%s)",(email,pw_hash(password)))
            cur.execute("SELECT count(*) n FROM services")
            if cur.fetchone()["n"]==0:
                seed=[("تأشيرة الولايات المتحدة","United States Tourist Visa","visa","United States","USD"),("تأشيرة شنغن","Schengen Tourist Visa","visa","Schengen Area","EGP"),("البرتغال D7","Portugal D7","residency","Portugal","EUR"),("البرتغال D2","Portugal D2","residency","Portugal","EUR"),("البرتغال D8","Portugal D8","residency","Portugal","EUR"),("بطاقة الفرص الألمانية","German Opportunity Card","residency","Germany","EUR"),("إعداد برنامج رحلة إلى مصر","Travel Itinerary to Egypt","travel_document","Egypt","USD"),("خطاب ضمان","Guarantee Letter","travel_document","Egypt","USD"),("تجهيز ملف فقط","Visa File Preparation Only","standalone","","EGP"),("حجز موعد سفارة فقط","Embassy Appointment Only","standalone","","EGP"),("حجز طيران فقط","Flight Booking Only","standalone","","EGP"),("حجز فندق فقط","Hotel Booking Only","standalone","","EGP"),("حجز طيران وفندق","Flight and Hotel Booking","standalone","","EGP"),("تقييم موقف التأشيرة","Visa Profile Assessment","consultation","Multiple Destinations","EGP")]
                for ar,en,cat,country,currency in seed:cur.execute("INSERT INTO services(name_ar,name_en,category,country,currency) VALUES(%s,%s,%s,%s,%s)",(ar,en,cat,country,currency))
@app.on_event("startup")
def startup():init_db()
@app.get("/",response_class=HTMLResponse)
def index():return (STATIC/"index.html").read_text(encoding="utf-8")
@app.get("/api/health")
def health():sql("SELECT 1",one=True);return {"status":"ok","database":"connected"}
@app.post("/api/auth/register")
def register(d:dict,response:Response):
    name=str(d.get("name","")).strip();email=str(d.get("email","")).strip().lower();password=str(d.get("password",""))
    if len(name)<2 or "@" not in email or len(password)<10:raise HTTPException(400,"Enter valid name, email and password (10+ characters).")
    if sql("SELECT id FROM users WHERE lower(email)=lower(%s)",(email,),one=True):raise HTTPException(409,"Email already registered.")
    assigned=assign_customer()
    row=sql("INSERT INTO users(role,name,email,password_hash,phone,country,city,assigned_employee_id) VALUES('customer',%s,%s,%s,%s,%s,%s,%s) RETURNING id",(name,email,pw_hash(password),d.get("phone",""),d.get("country",""),d.get("city",""),assigned),one=True)
    token=secrets.token_urlsafe(32);sql("INSERT INTO sessions(user_id,token_hash,expires_at) VALUES(%s,%s,now()+interval '30 days')",(row["id"],tokhash(token)))
    response.set_cookie("zed_session",token,httponly=True,secure=True,samesite="lax",max_age=2592000);audit({"id":row["id"]},"customer_registered","user",row["id"])
    if assigned:notify(assigned,"New customer assigned",name+" registered and was assigned to you.")
    return {"ok":True,"user":{"id":row["id"],"role":"customer","name":name,"email":email}}
@app.post("/api/auth/login")
def login(d:dict,response:Response):
    email=str(d.get("email","")).strip().lower();u=sql("SELECT * FROM users WHERE lower(email)=lower(%s) AND active=TRUE",(email,),one=True)
    if not u or not pw_ok(str(d.get("password","")),u["password_hash"]):raise HTTPException(401,"Email or password is incorrect.")
    token=secrets.token_urlsafe(32);sql("INSERT INTO sessions(user_id,token_hash,expires_at) VALUES(%s,%s,now()+interval '30 days')",(u["id"],tokhash(token)))
    response.set_cookie("zed_session",token,httponly=True,secure=True,samesite="lax",max_age=2592000);audit(u,"login","session",u["id"])
    return {"ok":True,"user":{"id":u["id"],"role":u["role"],"name":u["name"],"email":u["email"]}}
@app.post("/api/auth/logout")
def logout(req:Request,res:Response):
    t=req.cookies.get("zed_session")
    if t:sql("DELETE FROM sessions WHERE token_hash=%s",(tokhash(t),))
    res.delete_cookie("zed_session");return {"ok":True}
@app.get("/api/auth/me")
def me(u=Depends(current)):return {"user":u}
@app.get("/api/dashboard")
def dashboard(u=Depends(current)):
    if u["role"]=="management":
        m={"customers":sql("SELECT count(*) n FROM users WHERE role='customer'",one=True)["n"],"applications":sql("SELECT count(*) n FROM applications",one=True)["n"],"pending_payments":sql("SELECT count(*) n FROM payments WHERE status='pending'",one=True)["n"],"open_tasks":sql("SELECT count(*) n FROM tasks WHERE status<>'done'",one=True)["n"],"revenue":sql("SELECT COALESCE(sum(amount),0) n FROM payments WHERE status='verified'",one=True)["n"]}
    elif u["role"]=="team":
        m={"customers":sql("SELECT count(*) n FROM users WHERE role='customer' AND assigned_employee_id=%s",(u["id"],),one=True)["n"],"applications":sql("SELECT count(*) n FROM applications WHERE assigned_to=%s",(u["id"],),one=True)["n"],"open_tasks":sql("SELECT count(*) n FROM tasks WHERE assignee_id=%s AND status<>'done'",(u["id"],),one=True)["n"]}
    else:m={"applications":sql("SELECT count(*) n FROM applications WHERE customer_id=%s",(u["id"],),one=True)["n"],"documents":sql("SELECT count(*) n FROM documents WHERE customer_id=%s",(u["id"],),one=True)["n"],"completed_services":u["completed_services"]}
    return {"role":u["role"],"metrics":m}
@app.get("/api/services")
def services(u=Depends(current)):return {"items":sql("SELECT * FROM services WHERE active=TRUE ORDER BY category,name_en",all=True)}
@app.post("/api/services")
def add_service(d:dict,u=Depends(require("management"))):
    row=sql("INSERT INTO services(name_ar,name_en,category,country,description_ar,description_en,currency,price,requirements) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb) RETURNING id",(d["name_ar"],d["name_en"],d.get("category","visa"),d.get("country",""),d.get("description_ar",""),d.get("description_en",""),d.get("currency","EGP"),d.get("price"),json.dumps(d.get("requirements",[]))),one=True)
    audit(u,"service_created","service",row["id"]);return {"id":row["id"]}
@app.get("/api/customers")
def customers(u=Depends(require("team","management"))):
    if u["role"]=="management":rows=sql("SELECT c.id,c.name,c.email,c.phone,c.country,c.city,c.completed_services,c.assigned_employee_id,t.name assigned_employee_name FROM users c LEFT JOIN users t ON t.id=c.assigned_employee_id WHERE c.role='customer' ORDER BY c.created_at DESC LIMIT 500",all=True)
    else:rows=sql("SELECT id,name,email,phone,country,city,completed_services FROM users WHERE role='customer' AND assigned_employee_id=%s ORDER BY created_at DESC LIMIT 500",(u["id"],),all=True)
    return {"items":rows}
@app.get("/api/employees")
def employees(u=Depends(require("management"))):return {"items":sql("SELECT id,name,email,role,active,bio,created_at FROM users WHERE role IN ('team','management') ORDER BY role,lower(name)",all=True)}
@app.post("/api/employees")
def add_employee(d:dict,u=Depends(require("management"))):
    if d.get("role") not in ("team","management") or len(str(d.get("password",""))) < 12:raise HTTPException(400,"Use a valid role and a 12+ character password.")
    row=sql("INSERT INTO users(role,name,email,password_hash,phone,bio) VALUES(%s,%s,%s,%s,%s,%s) RETURNING id",(d["role"],d["name"],d["email"].lower(),pw_hash(d["password"]),d.get("phone",""),d.get("bio","")),one=True)
    audit(u,"employee_created","user",row["id"]);return {"id":row["id"]}
@app.get("/api/applications")
def applications(u=Depends(current)):
    base="SELECT a.*,s.name_en service_name,s.name_ar service_name_ar,c.name customer_name FROM applications a JOIN services s ON s.id=a.service_id JOIN users c ON c.id=a.customer_id"
    if u["role"]=="management":rows=sql(base+" ORDER BY a.created_at DESC LIMIT 500",all=True)
    elif u["role"]=="team":rows=sql(base+" WHERE a.assigned_to=%s ORDER BY a.created_at DESC LIMIT 500",(u["id"],),all=True)
    else:rows=sql(base+" WHERE a.customer_id=%s ORDER BY a.created_at DESC LIMIT 100",(u["id"],),all=True)
    for r in rows:r["refund_eligible"]=not r["appointment_booked"] and r["status"] not in ("completed","cancelled","archived")
    return {"items":rows}
@app.post("/api/applications")
def create_application(d:dict,u=Depends(current)):
    cid=int(d.get("customer_id",u["id"])) if u["role"]!="customer" else u["id"]
    if u["role"]=="team":customer_access(u,cid)
    s=sql("SELECT * FROM services WHERE id=%s AND active=TRUE",(int(d.get("service_id",0)),),one=True)
    c=sql("SELECT id,assigned_employee_id FROM users WHERE id=%s AND role='customer'",(cid,),one=True)
    if not s or not c:raise HTTPException(404,"Service or customer not found.")
    if u["role"]=="team" and c["assigned_employee_id"]!=u["id"]:raise HTTPException(403,"Not assigned to you.")
    amount=float(d.get("amount") or s["price"] or 0)
    if u["role"]=="customer" and s["price"] is None:amount=0
    a=sql("INSERT INTO applications(customer_id,service_id,assigned_to,amount,currency) VALUES(%s,%s,%s,%s,%s) RETURNING id",(cid,s["id"],c["assigned_employee_id"],amount,s["currency"]),one=True)
    audit(u,"application_created","application",a["id"]);return {"id":a["id"]}
@app.post("/api/applications/{aid}/appointment")
def appointment(aid:int,d:dict,u=Depends(require("management","team"))):
    a=sql("SELECT * FROM applications WHERE id=%s",(aid,),one=True)
    if not a:raise HTTPException(404,"Application not found.")
    if u["role"]=="team" and a["assigned_to"]!=u["id"]:raise HTTPException(403,"Not assigned to you.")
    sql("UPDATE applications SET appointment_booked=TRUE,appointment_date=%s,appointment_time=%s,appointment_location=%s,appointment_reference=%s,appointment_notes=%s,status='appointment_booked',stage='Appointment booked',updated_at=now() WHERE id=%s",(d.get("date") or None,d.get("time",""),d.get("location",""),d.get("reference",""),d.get("notes",""),aid))
    notify(a["customer_id"],"Appointment confirmed","Your embassy appointment has been booked.");audit(u,"appointment_confirmed","application",aid);return {"ok":True,"refund_eligible":False}
@app.post("/api/refunds")
def refund(d:dict,u=Depends(require("customer"))):
    a=sql("SELECT * FROM applications WHERE id=%s AND customer_id=%s",(int(d.get("application_id",0)),u["id"]),one=True)
    if not a:raise HTTPException(404,"Application not found.")
    if a["appointment_booked"] or a["status"] in ("completed","cancelled","archived"):raise HTTPException(409,"Refund is unavailable after appointment booking.")
    paid=sql("SELECT COALESCE(sum(p.amount),0) n FROM payments p JOIN invoices i ON i.id=p.invoice_id WHERE p.customer_id=%s AND p.status='verified' AND i.application_id=%s",(u["id"],a["id"]),one=True)["n"] or a["amount"]
    r=sql("INSERT INTO refunds(application_id,customer_id,amount,currency,reason) VALUES(%s,%s,%s,%s,%s) RETURNING id",(a["id"],u["id"],paid,a["currency"],str(d.get("reason",""))[:1000]),one=True)
    for m in sql("SELECT id FROM users WHERE role='management'",all=True):notify(m["id"],"New refund request","Application #"+str(a["id"])+" needs review.")
    audit(u,"refund_requested","refund",r["id"]);return {"id":r["id"],"amount":float(paid)}
@app.get("/api/refunds")
def refunds(u=Depends(current)):
    if u["role"]=="management":rows=sql("SELECT r.*,c.name customer_name FROM refunds r JOIN users c ON c.id=r.customer_id ORDER BY r.created_at DESC",all=True)
    elif u["role"]=="team":rows=sql("SELECT r.* FROM refunds r JOIN users c ON c.id=r.customer_id WHERE c.assigned_employee_id=%s ORDER BY r.created_at DESC",(u["id"],),all=True)
    else:rows=sql("SELECT * FROM refunds WHERE customer_id=%s ORDER BY created_at DESC",(u["id"],),all=True)
    return {"items":rows}
@app.post("/api/refunds/{rid}/decision")
def refund_decision(rid:int,d:dict,u=Depends(require("management"))):
    if d.get("status") not in ("approved","rejected"):raise HTTPException(400,"Invalid status.")
    r=sql("SELECT * FROM refunds WHERE id=%s",(rid,),one=True)
    if not r:raise HTTPException(404,"Refund not found.")
    sql("UPDATE refunds SET status=%s,decision_reason=%s,decided_by=%s,updated_at=now() WHERE id=%s",(d["status"],str(d.get("reason",""))[:1000],u["id"],rid))
    notify(r["customer_id"],"Refund decision","Your refund request was "+d["status"]);audit(u,"refund_decided","refund",rid);return {"ok":True}
@app.post("/api/payments")
def payment(d:dict,u=Depends(current)):
    cid=u["id"] if u["role"]=="customer" else int(d.get("customer_id",0))
    if u["role"]=="team":customer_access(u,cid)
    amount=float(d.get("amount",0));method=d.get("method","vodafone_cash")
    if amount<=0 or method not in ("vodafone_cash","cash"):raise HTTPException(400,"Enter a valid amount and payment method.")
    p=sql("INSERT INTO payments(invoice_id,customer_id,amount,currency,method,note,recorded_by) VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING id",(d.get("invoice_id"),cid,amount,d.get("currency","EGP"),method,str(d.get("note",""))[:1000],u["id"]),one=True)
    for m in sql("SELECT id FROM users WHERE role='management'",all=True):notify(m["id"],"Payment verification","Payment #"+str(p["id"])+" needs review.")
    audit(u,"payment_recorded","payment",p["id"]);return {"id":p["id"],"status":"pending"}
@app.get("/api/payments")
def payments(u=Depends(current)):
    if u["role"]=="management":rows=sql("SELECT p.*,c.name customer_name FROM payments p JOIN users c ON c.id=p.customer_id ORDER BY p.created_at DESC",all=True)
    elif u["role"]=="team":rows=sql("SELECT p.*,c.name customer_name FROM payments p JOIN users c ON c.id=p.customer_id WHERE c.assigned_employee_id=%s ORDER BY p.created_at DESC",(u["id"],),all=True)
    else:rows=sql("SELECT * FROM payments WHERE customer_id=%s ORDER BY created_at DESC",(u["id"],),all=True)
    return {"items":rows}
@app.post("/api/payments/{pid}/verify")
def verify_payment(pid:int,d:dict,u=Depends(require("management"))):
    if d.get("status") not in ("verified","rejected"):raise HTTPException(400,"Invalid status.")
    p=sql("SELECT * FROM payments WHERE id=%s",(pid,),one=True)
    if not p:raise HTTPException(404,"Payment not found.")
    sql("UPDATE payments SET status=%s,verified_by=%s,verified_at=now(),note=concat(coalesce(note,''),%s) WHERE id=%s",(d["status"],u["id"],"\n"+str(d.get("note",""))[:500],pid))
    notify(p["customer_id"],"Payment update","Your payment was "+d["status"]);audit(u,"payment_verified","payment",pid);return {"ok":True}
@app.get("/api/tasks")
def tasks(u=Depends(current)):
    if u["role"]=="management":rows=sql("SELECT t.*,e.name assignee_name FROM tasks t JOIN users e ON e.id=t.assignee_id ORDER BY t.created_at DESC",all=True)
    elif u["role"]=="team":rows=sql("SELECT * FROM tasks WHERE assignee_id=%s OR transfer_to=%s ORDER BY created_at DESC",(u["id"],u["id"]),all=True)
    else:rows=[]
    return {"items":rows}
@app.post("/api/tasks")
def add_task(d:dict,u=Depends(require("team","management"))):
    aid=int(d.get("assignee_id") or u["id"])
    if u["role"]=="team" and aid!=u["id"]:raise HTTPException(403,"Team may assign tasks to themselves only.")
    r=sql("INSERT INTO tasks(title,description,assignee_id,created_by,customer_id,due_date,priority) VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING id",(str(d.get("title","New task"))[:200],str(d.get("description",""))[:2000],aid,u["id"],d.get("customer_id"),d.get("due_date") or None,d.get("priority","normal")),one=True)
    notify(aid,"New task",str(d.get("title","You have a new task")));audit(u,"task_created","task",r["id"]);return {"id":r["id"]}
@app.post("/api/tasks/{tid}/transfer")
def transfer_task(tid:int,d:dict,u=Depends(require("team","management"))):
    t=sql("SELECT * FROM tasks WHERE id=%s",(tid,),one=True)
    if not t or (u["role"]=="team" and t["assignee_id"]!=u["id"]):raise HTTPException(404,"Task not found or not yours.")
    target=int(d.get("to_employee_id",0))
    if not sql("SELECT id FROM users WHERE id=%s AND role='team' AND active=TRUE",(target,),one=True):raise HTTPException(404,"Receiving employee not found.")
    sql("UPDATE tasks SET transfer_to=%s,transfer_status='pending' WHERE id=%s",(target,tid));notify(target,"Task transfer request","Task #"+str(tid)+" is offered to you.");return {"ok":True}
@app.post("/api/tasks/{tid}/transfer/decision")
def task_transfer_decision(tid:int,d:dict,u=Depends(require("team"))):
    t=sql("SELECT * FROM tasks WHERE id=%s",(tid,),one=True)
    if not t or t["transfer_to"]!=u["id"] or t["transfer_status"]!="pending":raise HTTPException(403,"No pending transfer.")
    yes=bool(d.get("accept"));sql("UPDATE tasks SET assignee_id=CASE WHEN %s THEN %s ELSE assignee_id END,transfer_to=NULL,transfer_status=%s WHERE id=%s",(yes,u["id"],"accepted" if yes else "rejected",tid))
    if yes:notify(t["assignee_id"],"Task transfer accepted","Task #"+str(tid)+" was accepted.");return {"ok":True}
@app.get("/api/documents")
def documents(u=Depends(current)):
    if u["role"]=="management":rows=sql("SELECT d.*,c.name customer_name FROM documents d JOIN users c ON c.id=d.customer_id ORDER BY d.created_at DESC",all=True)
    elif u["role"]=="team":rows=sql("SELECT d.* FROM documents d JOIN users c ON c.id=d.customer_id WHERE c.assigned_employee_id=%s ORDER BY d.created_at DESC",(u["id"],),all=True)
    else:rows=sql("SELECT * FROM documents WHERE customer_id=%s ORDER BY created_at DESC",(u["id"],),all=True)
    return {"items":rows}
@app.post("/api/documents")
async def upload_document(application_id:Optional[int]=Form(None),document_type:str=Form("Other"),file:UploadFile=File(...),u=Depends(current)):
    if application_id:a=app_access(u,application_id);cid=a["customer_id"]
    elif u["role"]=="customer":cid=u["id"]
    else:raise HTTPException(400,"Select an application.")
    data=await file.read(MAX_UPLOAD+1)
    if len(data)>MAX_UPLOAD:raise HTTPException(413,"Maximum file size is 30 MB.")
    ext=Path(file.filename or "").suffix.lower()
    if ext not in {".pdf",".png",".jpg",".jpeg",".webp",".docx",".xlsx",".zip",".txt",".mp3",".m4a",".ogg",".wav",".webm"}:raise HTTPException(415,"Unsupported file type.")
    stored=uuid.uuid4().hex+ext;(UPLOAD_DIR/stored).write_bytes(data)
    r=sql("INSERT INTO documents(customer_id,application_id,filename,stored_name,mime_type,size_bytes,document_type,uploaded_by) VALUES(%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",(cid,application_id,file.filename or stored,stored,file.content_type or "application/octet-stream",len(data),document_type,u["id"]),one=True)
    audit(u,"document_uploaded","document",r["id"]);return {"id":r["id"],"status":"under_review"}
@app.get("/api/documents/{did}/download")
def download_document(did:int,u=Depends(current)):
    d=sql("SELECT * FROM documents WHERE id=%s",(did,),one=True)
    if not d:raise HTTPException(404,"Document not found.")
    customer_access(u,d["customer_id"]);p=UPLOAD_DIR/d["stored_name"]
    if not p.exists():raise HTTPException(404,"File missing.")
    return FileResponse(p,filename=d["filename"],media_type=d["mime_type"])
@app.get("/api/notifications")
def notifications(u=Depends(current)):return {"items":sql("SELECT * FROM notifications WHERE user_id=%s ORDER BY created_at DESC LIMIT 100",(u["id"],),all=True)}
@app.get("/api/search")
def search(qs:str="",u=Depends(require("team","management"))):
    term="%"+qs.strip()+"%"
    if len(qs.strip())<2:return {"customers":[],"applications":[],"tasks":[]}
    if u["role"]=="management":
        cs=sql("SELECT id,name,email,phone FROM users WHERE role='customer' AND (name ILIKE %s OR email ILIKE %s OR phone ILIKE %s OR passport_no ILIKE %s) LIMIT 30",(term,term,term,term),all=True)
        aps=sql("SELECT a.id,a.status,s.name_en service_name,c.name customer_name FROM applications a JOIN services s ON s.id=a.service_id JOIN users c ON c.id=a.customer_id WHERE c.name ILIKE %s OR s.name_en ILIKE %s LIMIT 30",(term,term),all=True)
        ts=sql("SELECT id,title,status FROM tasks WHERE title ILIKE %s LIMIT 20",(term,),all=True)
    else:
        cs=sql("SELECT id,name,email,phone FROM users WHERE role='customer' AND assigned_employee_id=%s AND (name ILIKE %s OR email ILIKE %s OR phone ILIKE %s OR passport_no ILIKE %s) LIMIT 30",(u["id"],term,term,term,term),all=True)
        aps=sql("SELECT a.id,a.status,s.name_en service_name,c.name customer_name FROM applications a JOIN services s ON s.id=a.service_id JOIN users c ON c.id=a.customer_id WHERE a.assigned_to=%s AND (c.name ILIKE %s OR s.name_en ILIKE %s) LIMIT 30",(u["id"],term,term),all=True)
        ts=sql("SELECT id,title,status FROM tasks WHERE assignee_id=%s AND title ILIKE %s LIMIT 20",(u["id"],term),all=True)
    return {"customers":cs,"applications":aps,"tasks":ts}
@app.get("/api/announcements")
def announcements(u=Depends(require("team","management"))):return {"items":sql("SELECT a.*,u.name author FROM announcements a JOIN users u ON u.id=a.created_by ORDER BY a.created_at DESC",all=True)}
@app.post("/api/announcements")
def publish(d:dict,u=Depends(require("management"))):
    r=sql("INSERT INTO announcements(title,body,created_by) VALUES(%s,%s,%s) RETURNING id",(str(d.get("title",""))[:200],str(d.get("body",""))[:5000],u["id"]),one=True)
    for m in sql("SELECT id FROM users WHERE role='team' AND active=TRUE",all=True):notify(m["id"],"Company announcement",str(d.get("title","")))
    return {"id":r["id"]}
@app.get("/api/reports")
def reports(u=Depends(require("management"))):return {"revenue":sql("SELECT currency,sum(amount) total FROM payments WHERE status='verified' GROUP BY currency",all=True),"audit_events":sql("SELECT count(*) n FROM audit_logs",one=True)["n"]}
