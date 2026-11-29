import os, io, csv, json, asyncio, re
from datetime import datetime, timedelta, timezone
from email import policy
from email.parser import BytesParser
from fastapi import FastAPI, Depends, File, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect, Response
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import func, or_, text as sql_text
import models, schemas, intel
from database import engine, get_db, SessionLocal
from auth import hash_password, verify_password, create_token, get_current_user, decode_token, generate_api_key
from ml import predictor

models.Base.metadata.create_all(bind=engine)

def _ensure_columns():
    """create_all() never ALTERs existing tables - add newer columns to
    databases created by earlier versions (SQLite + Postgres)."""
    from sqlalchemy import inspect as sa_inspect
    try:
        cols = {c["name"] for c in sa_inspect(engine).get_columns("scans")}
        if "breakdown" not in cols:
            with engine.begin() as conn:
                conn.execute(sql_text("ALTER TABLE scans ADD COLUMN breakdown JSON"))
    except Exception as e:
        print(f"[DB] column check skipped: {e}")
_ensure_columns()
predictor.load_models()

app = FastAPI(title="PHISHRADAR X API", version="1.0.0")
origins = os.getenv("CORS_ORIGINS","http://localhost:3000,http://127.0.0.1:3000").split(",")
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

# WebSocket manager
class Manager:
    def __init__(self): self.active=[]
    async def connect(self, ws): await ws.accept(); self.active.append(ws)
    def disconnect(self, ws):
        if ws in self.active: self.active.remove(ws)
    async def broadcast(self, data):
        dead=[]
        for ws in list(self.active):
            try: await ws.send_json(data)
            except Exception: dead.append(ws)
        for d in dead: self.disconnect(d)
manager = Manager()

def user_out(u): return {"id":u.id,"email":u.email,"full_name":u.full_name,"created_at":u.created_at.isoformat() if u.created_at else None}

@app.get("/api/health")
def health():
    db_ok=True
    try:
        db=SessionLocal(); db.execute(func.count(models.User.id).select()); db.close()
    except Exception: db_ok=False
    return {"status":"ok","database":db_ok,"ml_loaded":predictor.model_loaded(),"service":"PHISHRADAR X"}

@app.get("/api/model/info")
def model_info(): return {"loaded":predictor.model_loaded(),"metrics":predictor.get_metrics()}

@app.post("/api/auth/register")
def register(data: schemas.RegisterIn, db: Session = Depends(get_db)):
    if len(data.password) < 8: raise HTTPException(400,"Password must be at least 8 characters")
    if db.query(models.User).filter(models.User.email==data.email).first(): raise HTTPException(400,"Email already registered")
    u=models.User(email=data.email, full_name=data.full_name, hashed_password=hash_password(data.password))
    db.add(u); db.commit(); db.refresh(u)
    return {"access_token":create_token(u.id,u.email),"token_type":"bearer","user":user_out(u)}

@app.post("/api/auth/login")
def login(data: schemas.LoginIn, db: Session = Depends(get_db)):
    u=db.query(models.User).filter(models.User.email==data.email).first()
    if not u or not verify_password(data.password, u.hashed_password): raise HTTPException(401,"Invalid email or password")
    return {"access_token":create_token(u.id,u.email),"token_type":"bearer","user":user_out(u)}

@app.get("/api/auth/me")
def me(user=Depends(get_current_user)): return user_out(user)

@app.post("/api/auth/logout")
def logout(user=Depends(get_current_user)): return {"message":"Logged out. Discard token on client."}

async def save_scan(db, user, scan_type, result, **kw):
    s=models.Scan(type=scan_type, user_id=user.id, risk_score=result["risk_score"], classification=result["classification"], severity=result["severity"], indicators=result["indicators"], breakdown=result.get("breakdown", {}), ml_probability=result["ml_probability"], explanation=result["explanation"], **kw)
    db.add(s); db.commit(); db.refresh(s)
    await manager.broadcast({"event":"new_scan","scan":s.to_dict()})
    intel.schedule_alert(s.to_dict())
    return s

def run_url_scan(url: str):
    """Full URL pipeline: ML + rules, then live enrichment checks
    (redirect resolver, RDAP age, TLS cert, threat intel). Enrichment is
    fail-soft - offline it changes nothing."""
    base = predictor.predict_url(url)
    try:
        enrich = intel.enrich_url(url, predictor.predict_url)
    except Exception as e:
        print(f"[INTEL] enrichment failed: {e}")
        enrich = None
    if enrich and (enrich.get("bonus") or enrich.get("checks")):
        return predictor.predict_url(url, enrich=enrich)
    return base

@app.post("/api/scan/email")
async def scan_email(data: schemas.EmailScanIn, db: Session = Depends(get_db), user=Depends(get_current_user)):
    if not (data.subject or data.body): raise HTTPException(400,"Provide at least a subject or body")
    result=predictor.predict_email(data.sender, data.subject, data.body, data.headers or "")
    s=await save_scan(db,user,"email",result, sender=data.sender, subject=data.subject, input_data=f"From: {data.sender}\nSubject: {data.subject}\n\n{data.body}")
    return s.to_dict()

@app.post("/api/scan/url")
async def scan_url(data: schemas.UrlScanIn, db: Session = Depends(get_db), user=Depends(get_current_user)):
    if not data.url.strip(): raise HTTPException(400,"URL is required")
    result=run_url_scan(data.url.strip())
    s=await save_scan(db,user,"url",result, url=data.url, input_data=data.url)
    return s.to_dict()

def _parse_url_list(data: schemas.BulkScanIn):
    urls = list(data.urls or [])
    if data.text:
        urls += [t.strip() for t in re.split(r"[\n,;]+", data.text)]
    seen, out = set(), []
    for u in urls:
        u = (u or "").strip().strip('"').strip("'")
        if u and u.lower() not in seen:
            seen.add(u.lower()); out.append(u)
    return out[:100]

@app.post("/api/scan/bulk")
async def scan_bulk(data: schemas.BulkScanIn, db: Session = Depends(get_db), user=Depends(get_current_user)):
    urls = _parse_url_list(data)
    if not urls: raise HTTPException(400,"Provide at least one URL (list or text)")
    items = []
    for u in urls:
        result = run_url_scan(u)
        s = await save_scan(db, user, "url", result, url=u, input_data=u)
        items.append(s.to_dict())
    summary = {"total": len(items),
               "phishing": sum(1 for i in items if i["classification"]=="Phishing"),
               "suspicious": sum(1 for i in items if i["classification"]=="Suspicious"),
               "safe": sum(1 for i in items if i["classification"]=="Safe")}
    return {"summary": summary, "items": items}

@app.post("/api/scan/qr")
async def scan_qr(file: UploadFile = File(...), db: Session = Depends(get_db), user=Depends(get_current_user)):
    raw = await file.read()
    if len(raw) > 5_000_000: raise HTTPException(400,"Image too large (max 5 MB)")
    decoded = _decode_qr(raw)
    if not decoded: raise HTTPException(400,"No QR code found in the image")
    url = decoded.strip()
    if "://" not in url: url = "http://" + url
    result = run_url_scan(url)
    s = await save_scan(db, user, "qr", result, url=url, input_data=decoded)
    return s.to_dict()

def _decode_qr(raw: bytes):
    """Decode the first QR code in an image with OpenCV. Returns text or None."""
    try:
        import numpy as np, cv2
        img = cv2.imdecode(np.frombuffer(raw, dtype=np.uint8), cv2.IMREAD_COLOR)
        if img is None: return None
        detector = cv2.QRCodeDetector()
        data, _points, _ = detector.detectAndDecode(img)
        if data: return data
        # retry upscaled - helps small / low-res QR images
        big = cv2.resize(img, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
        data, _points, _ = detector.detectAndDecode(big)
        return data or None
    except Exception as e:
        print(f"[QR] decode failed: {e}")
        return None

@app.post("/api/scan/email/eml")
async def scan_eml(file: UploadFile = File(...), db: Session = Depends(get_db), user=Depends(get_current_user)):
    raw = await file.read()
    if len(raw) > 5_000_000: raise HTTPException(400,"File too large (max 5 MB)")
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw)
    except Exception:
        raise HTTPException(400,"Could not parse .eml file")
    sender = str(msg.get("From", "") or "")
    subject = str(msg.get("Subject", "") or "")
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                try: body += part.get_content() + "\n"
                except Exception: pass
        if not body:
            for part in msg.walk():
                if part.get_content_type() == "text/html":
                    try: body += re.sub(r"<[^>]+>", " ", part.get_content())
                    except Exception: pass
    else:
        try:
            content = msg.get_content()
            body = re.sub(r"<[^>]+>", " ", content) if msg.get_content_type() == "text/html" else content
        except Exception:
            body = ""
    headers = "\n".join(f"{k}: {v}" for k, v in msg.items())
    if not (subject or body): raise HTTPException(400,"The .eml file has no subject or body to analyze")
    result = predictor.predict_email(sender, subject, body[:20000], headers)
    s = await save_scan(db, user, "email", result, sender=sender, subject=subject,
                        input_data=f"From: {sender}\nSubject: {subject}\n\n{body[:5000]}")
    return s.to_dict()

# ------------------------------------------------------------ API keys
@app.post("/api/settings/api-keys")
def create_api_key(data: schemas.ApiKeyIn, db: Session = Depends(get_db), user=Depends(get_current_user)):
    full, prefix, key_hash = generate_api_key()
    rec = models.ApiKey(user_id=user.id, name=(data.name or "default")[:60], key_prefix=prefix, key_hash=key_hash)
    db.add(rec); db.commit(); db.refresh(rec)
    out = rec.to_dict(); out["api_key"] = full  # shown exactly once
    return out

@app.get("/api/settings/api-keys")
def list_api_keys(db: Session = Depends(get_db), user=Depends(get_current_user)):
    rows = db.query(models.ApiKey).filter(models.ApiKey.user_id==user.id).order_by(models.ApiKey.created_at.desc()).all()
    return {"items": [r.to_dict() for r in rows]}

@app.delete("/api/settings/api-keys/{key_id}")
def revoke_api_key(key_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    rec = db.query(models.ApiKey).filter(models.ApiKey.id==key_id, models.ApiKey.user_id==user.id).first()
    if not rec: raise HTTPException(404,"API key not found")
    rec.revoked = 1; db.commit()
    return {"revoked": True, "id": key_id}

@app.get("/api/scans")
def list_scans(search:str="", type:str="", classification:str="", severity:str="", sort:str="newest", date_from:str="", date_to:str="", limit:int=Query(100,le=500), offset:int=0, db: Session = Depends(get_db), user=Depends(get_current_user)):
    q=db.query(models.Scan).filter(models.Scan.user_id==user.id)
    if search: q=q.filter(or_(models.Scan.input_data.ilike(f"%{search}%"), models.Scan.sender.ilike(f"%{search}%"), models.Scan.subject.ilike(f"%{search}%"), models.Scan.url.ilike(f"%{search}%")))
    if type: q=q.filter(models.Scan.type==type)
    if classification: q=q.filter(models.Scan.classification==classification)
    if severity: q=q.filter(models.Scan.severity==severity)
    if date_from:
        try: q=q.filter(models.Scan.created_at>=datetime.fromisoformat(date_from))
        except Exception: pass
    if date_to:
        try: q=q.filter(models.Scan.created_at<=datetime.fromisoformat(date_to))
        except Exception: pass
    if sort=="oldest": q=q.order_by(models.Scan.created_at.asc())
    elif sort=="risk_high": q=q.order_by(models.Scan.risk_score.desc())
    elif sort=="risk_low": q=q.order_by(models.Scan.risk_score.asc())
    else: q=q.order_by(models.Scan.created_at.desc())
    total=q.count()
    return {"total":total,"items":[s.to_dict() for s in q.offset(offset).limit(limit).all()]}

@app.get("/api/scans/{scan_id}")
def get_scan(scan_id:int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    s=db.query(models.Scan).filter(models.Scan.id==scan_id, models.Scan.user_id==user.id).first()
    if not s: raise HTTPException(404,"Scan not found")
    return s.to_dict()

@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id:int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    s=db.query(models.Scan).filter(models.Scan.id==scan_id, models.Scan.user_id==user.id).first()
    if not s: raise HTTPException(404,"Scan not found")
    db.delete(s); db.commit(); return {"deleted":True,"id":scan_id}

@app.get("/api/dashboard/stats")
def stats(db: Session = Depends(get_db), user=Depends(get_current_user)):
    q=db.query(models.Scan).filter(models.Scan.user_id==user.id)
    total=q.count()
    def cnt(cls): return q.filter(models.Scan.classification==cls).count()
    avg=db.query(func.avg(models.Scan.risk_score)).filter(models.Scan.user_id==user.id).scalar() or 0
    today_start=datetime.now(timezone.utc).replace(hour=0,minute=0,second=0,microsecond=0).replace(tzinfo=None)
    today=q.filter(models.Scan.created_at>=today_start).count()
    by_type={t:q.filter(models.Scan.type==t).count() for t in ["email","url","qr"]}
    trend=[]
    for i in range(6,-1,-1):
        day=(datetime.now(timezone.utc)-timedelta(days=i)).date()
        c=db.query(models.Scan).filter(models.Scan.user_id==user.id, func.date(models.Scan.created_at)==str(day)).count()
        trend.append({"date":str(day),"count":c})
    recent=[s.to_dict() for s in q.order_by(models.Scan.created_at.desc()).limit(10).all()]
    return {"total":total,"phishing":cnt("Phishing"),"suspicious":cnt("Suspicious"),"safe":cnt("Safe"),"avg_risk":round(float(avg),1),"today":today,"by_classification":{"Phishing":cnt("Phishing"),"Suspicious":cnt("Suspicious"),"Safe":cnt("Safe")},"by_type":by_type,"last_7_days":trend,"recent":recent}

@app.get("/api/radar")
def radar(db: Session = Depends(get_db), user=Depends(get_current_user)):
    items=db.query(models.Scan).filter(models.Scan.user_id==user.id).order_by(models.Scan.created_at.desc()).limit(50).all()
    return {"items":[s.to_dict() for s in items]}

@app.get("/api/reports/csv")
def report_csv(db: Session = Depends(get_db), user=Depends(get_current_user)):
    rows=db.query(models.Scan).filter(models.Scan.user_id==user.id).order_by(models.Scan.created_at.desc()).all()
    out=io.StringIO(); w=csv.writer(out)
    w.writerow(["id","type","sender","url","subject","risk_score","classification","severity","ml_probability","indicators","created_at"])
    for s in rows: w.writerow([s.id,s.type,s.sender,s.url,s.subject,s.risk_score,s.classification,s.severity,s.ml_probability,"; ".join(s.indicators or []),s.created_at])
    return Response(content=out.getvalue(), media_type="text/csv", headers={"Content-Disposition":"attachment; filename=phishradar-report.csv"})

@app.get("/api/reports/pdf")
def report_pdf(db: Session = Depends(get_db), user=Depends(get_current_user)):
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
    from reportlab.lib.styles import getSampleStyleSheet
    rows=db.query(models.Scan).filter(models.Scan.user_id==user.id).order_by(models.Scan.created_at.desc()).all()
    buf=io.BytesIO(); doc=SimpleDocTemplate(buf,pagesize=A4,title="PHISHRADAR X Report")
    styles=getSampleStyleSheet(); story=[Paragraph("PHISHRADAR X — Scan Report",styles["Title"]),Paragraph(f"User: {user.email} &nbsp; Total scans: {len(rows)} &nbsp; Generated: {datetime.now(timezone.utc).isoformat()}",styles["Normal"]),Spacer(1,12)]
    data=[["ID","Type","Target","Risk","Class","Severity","Date"]]
    for s in rows: data.append([str(s.id),s.type,(s.url or s.sender or s.subject)[:40],str(s.risk_score),s.classification,s.severity,str(s.created_at)[:19]])
    t=Table(data,repeatRows=1); t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#0ea5e9")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),0.5,colors.grey),("FONTSIZE",(0,0),(-1,-1),7)]))
    story.append(t); doc.build(story)
    return Response(content=buf.getvalue(), media_type="application/pdf", headers={"Content-Disposition":"attachment; filename=phishradar-report.pdf"})

@app.websocket("/ws/radar")
async def ws_radar(websocket: WebSocket, token: str = ""):
    payload=decode_token(token)
    if not payload: await websocket.close(code=4401); return
    await manager.connect(websocket)
    try:
        db=SessionLocal()
        items=db.query(models.Scan).filter(models.Scan.user_id==int(payload.get("sub",0))).order_by(models.Scan.created_at.desc()).limit(50).all()
        db.close()
        await websocket.send_json({"event":"initial","items":[s.to_dict() for s in items]})
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception:
        manager.disconnect(websocket)
