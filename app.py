import os
"""Webhook server: TradingView -> POST https://<host>/tv/<WEBHOOK_SECRET>  (body = the screener's JSON alert)."""
import json
import logging
import threading
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware

import dashboard

import config
from trader import Trader

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger("app")

if not config.WEBHOOK_SECRET or len(config.WEBHOOK_SECRET) < 16:
    raise SystemExit("Set WEBHOOK_SECRET (16+ random characters) before starting.")

from broker_webull import WebullBroker  # noqa: E402

broker = WebullBroker()
trader = Trader(broker)
app = FastAPI()


# ───────── security: constant-time secret check, browser safety headers ─────────
import hmac as _hmac


def _ok(secret):
    """Constant-time comparison so the secret can't be guessed from response timing."""
    return bool(secret) and _hmac.compare_digest(str(secret).encode(), config.WEBHOOK_SECRET.encode())


def _weak_secret(s):
    return len(s) < 24 or len(set(s)) < 8


if _weak_secret(config.WEBHOOK_SECRET):
    log.warning("SECURITY: WEBHOOK_SECRET is short or simple. Use the setup guide's 'Make my code' button (32 random characters).")


@app.middleware("http")
async def _security_headers(request, call_next):
    resp = await call_next(request)
    resp.headers["X-Frame-Options"] = "DENY"                 # can't be hidden inside another site (clickjacking)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"           # your private link is never sent to other sites
    p = request.url.path
    if p.startswith(("/dash/", "/status/", "/leads/", "/report/", "/pattern/")):
        resp.headers["Cache-Control"] = "no-store"            # not saved in shared/browser caches
    return resp



@app.exception_handler(OverflowError)
@app.exception_handler(ValueError)
async def _bad_input(request, exc):
    """Safety net: an impossible number from a form never crashes the server."""
    from fastapi.responses import JSONResponse
    log.warning("bad input on %s: %s", request.url.path, exc)
    return JSONResponse({"ok": False, "error": "invalid input"}, status_code=400)

app.add_middleware(CORSMiddleware, allow_origins=["https://nqalpha.com", "https://www.nqalpha.com"],
                   allow_methods=["POST", "GET"], allow_headers=["Content-Type"])

# ───────── NQ Alpha Options: request-access leads from nqalpha.com/#options ─────────
import sqlite3 as _sq, html as _html, datetime as _dt
def _leads_db():
    c = _sq.connect(config.DB_PATH.replace("flagtrader.db", "leads.db"))
    c.execute("CREATE TABLE IF NOT EXISTS leads(id INTEGER PRIMARY KEY, ts TEXT, name TEXT, email TEXT, phone TEXT, broker TEXT,"
              " experience TEXT, tradingview TEXT, notes TEXT, source TEXT, ip TEXT)")
    for col in ("interest", "approved", "account_size", "referral"):
        try:
            c.execute(f"ALTER TABLE leads ADD COLUMN {col} TEXT")
        except Exception:
            pass
    return c
_lead_hits = {}

@app.post("/lead")
async def lead(request: Request):
    try:
        d = await request.json()
    except Exception:
        raise HTTPException(status_code=400)
    if d.get("website"):                       # honeypot: bots fill hidden fields
        return {"ok": True}
    ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "")
    now = time.time(); hits = [t for t in _lead_hits.get(ip, []) if now - t < 3600]
    if len(hits) >= 5:
        raise HTTPException(status_code=429)
    _lead_hits[ip] = hits + [now]
    f = {k: str(d.get(k, ""))[:1000] for k in ("name", "email", "phone", "broker", "experience", "tradingview", "notes", "source", "interest",
                                                 "approved", "account_size", "referral")}
    f["referral"] = {"nqalpha_futures": "NQ Alpha Futures site", "instagram": "Instagram", "chatgpt": "ChatGPT / Google",
                     "friend": "Friend / Referral", "other": "Other"}.get(f["referral"], f["referral"])
    f["interest"] = {"futures": "Futures", "both": "Futures + Options"}.get(f["interest"].lower(), "Options")
    if not f["name"] or "@" not in f["email"]:
        raise HTTPException(status_code=400)
    c = _leads_db()
    c.execute("INSERT INTO leads(ts,name,email,phone,broker,experience,tradingview,notes,source,ip,interest,approved,account_size,referral)"
              " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (_dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"), f["name"], f["email"], f["phone"], f["broker"],
               f["experience"], f["tradingview"], f["notes"], f["source"], ip, f["interest"], f["approved"], f["account_size"], f["referral"]))
    c.commit(); c.close()
    log.info("NEW OPTIONS LEAD %s <%s>", f["name"], f["email"])
    try:
        import lead_mail; lead_mail.notify(f)
    except Exception as ex:
        log.warning("lead email skipped: %s", ex)
    return {"ok": True}

@app.get("/mailcheck/{secret}")
def mailcheck(secret: str, send: int = 0):
    """Email diagnostics. /mailcheck/<secret> shows settings (never the password); add ?send=1 to send a test alert now."""
    if not _ok(secret):
        raise HTTPException(status_code=404)
    import lead_mail as lm
    out = {"mode": "relay " + lm.MAIL_RELAY_URL if lm.MAIL_RELAY_URL else "resend" if lm.RESEND_API_KEY else "smtp" if lm.SMTP_HOST else "NOT CONFIGURED",
           "SMTP_HOST": lm.SMTP_HOST or None, "SMTP_PORT": lm.SMTP_PORT, "SMTP_USER": lm.SMTP_USER or None,
           "SMTP_PASS_set": bool(lm.SMTP_PASS), "SMTP_PASS_length": len(lm.SMTP_PASS.replace(" ", "")) if lm.SMTP_PASS else 0,
           "OWNER_EMAIL": lm.OWNER_EMAIL or None, "MAIL_FROM": lm.MAIL_FROM, "relay_secret_set": bool(lm.MAIL_RELAY_SECRET), "recent_sends": lm.LAST}
    if send:
        try:
            lm._send(lm.OWNER_EMAIL.split(","), "NQ Alpha Options - email test", "<p>Email is working. New applications will arrive like this.</p>")
            out["test"] = "sent to " + (lm.OWNER_EMAIL or "(no OWNER_EMAIL)")
        except Exception as ex:
            out["test"] = "FAILED: " + repr(ex)[:400]
    return out


@app.get("/leads/{secret}", response_class=HTMLResponse)
def leads(secret: str):
    if not _ok(secret):
        raise HTTPException(status_code=404)
    c = _leads_db(); rows = c.execute("SELECT ts,name,email,phone,broker,experience,tradingview,notes,interest,approved,account_size,referral FROM leads ORDER BY id DESC").fetchall(); c.close()
    e = lambda v: _html.escape(v or "")
    trs = "".join(f"<tr><td>{e(r[0][:16].replace('T',' '))}</td><td>{e(r[1])}</td><td><a href='mailto:{e(r[2])}'>{e(r[2])}</a></td><td>{e(r[3])}</td>"
                  f"<td>{e(r[8])}</td><td>{e(r[4])}</td><td>{e(r[9])}</td><td>{e(r[10])}</td><td>{e(r[11])}</td><td>{e(r[5])}</td><td>{e(r[6])}</td></tr>" for r in rows)
    return f"""<!doctype html><meta name=viewport content="width=device-width,initial-scale=1"><title>NQ Alpha Options · Leads</title>
<style>body{{background:#05080a;color:#dfe8ec;font:14px system-ui;margin:24px}}h1{{font-size:20px}}table{{border-collapse:collapse;width:100%}}
td,th{{border-bottom:1px solid #1c2a30;padding:9px;text-align:left;vertical-align:top}}th{{color:#7f939d;font-size:11px;text-transform:uppercase;letter-spacing:.08em}}a{{color:#b6f36a}}</style>
<h1>NQ Alpha Options · Requests ({len(rows)})</h1><table><tr><th>When (UTC)</th><th>Name</th><th>Email</th><th>Phone</th><th>Interested in</th><th>Broker</th><th>Approved</th><th>Account size</th><th>Heard from</th><th>Experience</th><th>TradingView</th></tr>{trs}</table>"""



def _loop():
    while True:
        try:
            trader.tick()
        except Exception:
            log.exception("tick failed")
        time.sleep(config.POLL_SECONDS)


threading.Thread(target=_loop, daemon=True).start()


@app.post("/tv/{secret}")
async def tv(secret: str, request: Request):
    if not _ok(secret):
        raise HTTPException(status_code=404)
    raw = (await request.body()).decode("utf-8", "replace").strip()
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        log.warning("non-JSON alert ignored: %s", raw[:200])
        return {"action": "ignored", "note": "not JSON - turn on Webhook mode in the screener settings"}
    return trader.on_signal(payload)


@app.get("/status/{secret}")
def status(secret: str):
    if not _ok(secret):
        raise HTTPException(status_code=404)
    return dict(trader.status(), weak_secret=_weak_secret(config.WEBHOOK_SECRET))


_PUB = {"t": 0.0, "body": None}


@app.get("/public/recent")
def public_recent():
    """Read-only feed of the most recent closed trades for nqalpha.com/options. No strikes or sizes."""
    import time as _t
    from fastapi.responses import JSONResponse
    if _PUB["body"] is None or _t.time() - _PUB["t"] > 30:
        with trader.lock:
            rows = trader.db.execute(
                "SELECT ticker, tf, opened_at, closed_at, buy_price, sell_price, pnl, pattern FROM positions "
                "WHERE state='CLOSED' AND buy_price > 0 AND sell_price IS NOT NULL ORDER BY closed_at DESC").fetchall()
        def item(r):
            return {"sym": r[0], "tf": "4H" if str(r[1]).upper().startswith("4") else "Daily",
                    "opened": (r[2] or "")[:10], "closed": (r[3] or "")[:10],
                    "ret_pct": round((r[5] / r[4] - 1) * 100, 1), "pnl": round(r[6] or 0),
                    "pattern": {"pennant": "Bull pennant", "wedge": "Falling wedge", "triangle": "Ascending triangle"}.get(r[7] or "", "Bull flag")}
        allr = [item(r) for r in rows]
        wins = sum(1 for x in allr if x["pnl"] > 0)
        _PUB["body"] = {"mode": "practice" if config.DRY_RUN else "live",
                        "updated": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
                        "summary": {"closed": len(allr), "wins": wins, "net": round(sum(x["pnl"] for x in allr)),
                                    "since": min((x["opened"] or x["closed"] for x in allr), default=""),
                                    "avg_win": round(sum(x["pnl"] for x in allr if x["pnl"] > 0) / max(wins, 1)),
                                    "avg_loss": round(sum(x["pnl"] for x in allr if x["pnl"] <= 0) / max(len(allr) - wins, 1)),
                                    "best_pct": max((x["ret_pct"] for x in allr), default=0)},
                        "trades": allr[:50]}
        _PUB["t"] = _t.time()
    return JSONResponse(_PUB["body"], headers={"Cache-Control": "public, max-age=30"})


@app.get("/")
def health():
    return {"ok": True, "dry_run": config.DRY_RUN}


@app.get("/probe/{secret}")
def probe(secret: str, sym: str = "AAPL"):
    """Connection check from the browser: accounts, a stock quote, nearby calls, one option quote. Places no orders."""
    if not _ok(secret):
        raise HTTPException(status_code=404)
    import datetime as dt
    out = {}

    def grab(name, fn):
        try:
            r = fn()
            out[name] = {"status": r.status_code, "body": r.json()} if hasattr(r, "status_code") else r
        except Exception as e:
            out[name] = {"error": str(e)[:500]}

    sym = sym.upper()
    grab("accounts", lambda: broker.trade.account_v2.get_account_list())
    grab("earnings_raw", lambda: broker.data.fundamentals.get_earnings_calendar(sym))
    grab("profile_raw", lambda: broker.data.instrument.get_company_profile(sym))
    try:
        out["parsed_next_earnings"] = broker.next_earnings(sym)
        out["parsed_sector"] = broker.sector(sym)
        out["parsed_bars_4h_last3"] = broker.bars(sym, "240", 10)[-3:]
        out["parsed_bars_d_last3"] = broker.bars(sym, "D", 10)[-3:]
    except Exception as e:
        out["extra_error"] = str(e)[:300]
    grab("stock_snapshot", lambda: broker.data.market_data.get_snapshot(sym, "US_STOCK"))
    try:
        px = broker.stock_price(sym)
        out["parsed_price"] = px
        d0 = (dt.date.today() + dt.timedelta(days=config.MIN_DTE)).isoformat()
        d1 = (dt.date.today() + dt.timedelta(days=config.MIN_DTE + 21)).isoformat()
        cs = broker.call_contracts(sym, d0, d1, px * 0.98, px * 1.15)
        out["parsed_contracts"] = cs[:8]
        out["picked_contract"] = trader.pick_contract(sym, px)
        if cs:
            grab("option_snapshot_raw", lambda: broker.data.option_market_data.get_option_snapshot(cs[0]["symbol"], "US_OPTION"))
            out["parsed_quote"] = broker.option_quote(cs[0]["symbol"])
    except Exception as e:
        out["parse_error"] = str(e)[:500]
    return out


_bar_cache = {}


@app.get("/pattern/{secret}")
def pattern(secret: str, id: int):
    if not _ok(secret):
        raise HTTPException(status_code=404)
    out = trader.pattern(id)
    if out is None:
        raise HTTPException(status_code=404)
    return out


@app.get("/bars/{secret}")
def bars(secret: str, sym: str, tf: str = "240"):
    if not _ok(secret):
        raise HTTPException(status_code=404)
    key = (sym.upper(), tf)
    hit = _bar_cache.get(key)
    if hit and time.time() - hit[0] < 300:
        return hit[1]
    try:
        data = broker.bars(sym.upper(), tf, 60)
    except Exception as e:
        return {"error": str(e)[:300], "bars": []}
    out = {"bars": data}
    _bar_cache[key] = (time.time(), out)
    return out


@app.get("/report/{secret}")
def report(secret: str, kind: str = "weekly"):
    """Build a report right now (kind=weekly or daily) and return it."""
    if not _ok(secret):
        raise HTTPException(status_code=404)
    import reports
    t = trader.clock()
    with trader.lock:
        body = reports.weekly_report(trader, t.date()) if kind == "weekly" else reports.daily_recap(trader, t.date())
        reports.save(trader, kind, t.date().isoformat(), body)
    return body


@app.post("/open/{secret}")
def open_position(secret: str, ticker: str, entry: float, stop: float, target: float, tf: str = "D", pattern: str = "pennant",
                  strike: float = 0, exp: str = "", price: float = 0):
    """Log a practice trade by hand (e.g. a MANUAL setup you decided to take)."""
    if not _ok(secret):
        raise HTTPException(status_code=404)
    import time as _t
    p = dict(type="support", ticker=ticker.upper(), tf=tf, pattern=pattern, entry=entry, stop=stop, target=target,
             close=0, score=-1, bar_time=f"manual-{int(_t.time())}", strike=strike or None, exp=exp or None, price=price or None)
    return trader.manual_open(p)


@app.get("/fix/{secret}")
def fix_entry(secret: str, id: int, price: float, qty: int = 0):
    """Correct a practice trade's entry price (and contracts). Open in a browser:
    /fix/<secret>?id=3&price=4.30&qty=2"""
    if not _ok(secret):
        raise HTTPException(status_code=404)
    with trader.lock:
        r = trader.db.execute("SELECT * FROM positions WHERE id=?", (id,)).fetchone()
        if not r:
            return {"ok": False, "error": f"no position {id}"}
        if r["buy_coid"] not in ("SIM", "SHADOW"):
            return {"ok": False, "error": "live order - fix it in Webull, not here"}
        kw = dict(buy_price=price, buy_limit=price)
        if qty > 0:
            kw.update(qty=qty, orig_qty=qty)
        trader._set(id, **kw)
        r = trader.db.execute("SELECT id,ticker,state,qty,buy_price FROM positions WHERE id=?", (id,)).fetchone()
    return {"ok": True, "position": dict(r)}


@app.post("/close/{secret}")
def close_position(secret: str, id: int, part: str = "all"):
    if not _ok(secret):
        raise HTTPException(status_code=404)
    return trader.manual_close(id, part)


@app.post("/target/{secret}")
def set_target(secret: str, id: int, kind: str = "pct", value: float = 0):
    """Take-profit set from the dashboard: kind = pct (option % gain), usd ($ profit on the trade) or price (option price)."""
    if not _ok(secret):
        raise HTTPException(status_code=404)
    return trader.set_take_profit(id, kind, value)


@app.post("/stoploss/{secret}")
def set_stoploss(secret: str, id: int, kind: str = "pct", value: float = 0):
    """Stop loss set from the dashboard: kind = pct (option % loss), usd ($ loss on the trade) or price (option price)."""
    if not _ok(secret):
        raise HTTPException(status_code=404)
    return trader.set_stop_loss(id, kind, value)


@app.post("/size/{secret}")
def set_size(secret: str, budget: float = 0, max_open: int = 0):
    """$ per trade and max open trades, applied to new trades."""
    if not _ok(secret):
        raise HTTPException(status_code=404)
    return trader.set_size(budget, max_open)


@app.post("/mode/{secret}")
def set_mode(secret: str, name: str):
    """One-tap risk mode: conservative | balanced | aggressive."""
    if not _ok(secret):
        raise HTTPException(status_code=404)
    return trader.set_mode(name)


@app.post("/pause/{secret}")
def set_pause(secret: str, on: int = 1):
    """on=1 stops new trades (open trades keep being managed); on=0 resumes."""
    if not _ok(secret):
        raise HTTPException(status_code=404)
    return trader.set_paused(bool(on))


@app.post("/alerts/{secret}")
def set_alerts(secret: str, topic: str = "", buys: int = 1, sells: int = 1, recap: int = 1, test: int = 0):
    """Phone alerts via the free ntfy app. test=1 sends a test push to the saved alert code."""
    if not _ok(secret):
        raise HTTPException(status_code=404)
    if test:
        ok = trader.notify("NQ Alpha Options", "Test alert: you'll get pings like this when the bot buys or sells.", sync=True)
        return {"ok": ok, "note": "test sent: check your phone" if ok else "could not send: save your alert code first", "error": None if ok else "could not send: save your alert code first"}
    return trader.set_alerts(topic, buys, sells, recap)


@app.post("/presets/{secret}")
def set_presets(secret: str, tp_kind: str = "pct", tp_value: float = 0, sl_kind: str = "pct", sl_value: float = 0):
    """Auto take-profit / stop loss applied to every new trade. A value of 0 turns that side off."""
    if not _ok(secret):
        raise HTTPException(status_code=404)
    return trader.set_presets(tp_kind, tp_value, sl_kind, sl_value)


@app.post("/reset/{secret}")
def reset(secret: str, confirm: str = ""):
    if not _ok(secret) or confirm != "yes":
        raise HTTPException(status_code=404)
    trader.reset()
    return {"ok": True, "note": "all trades, signals and reports cleared"}


TOP_STOCKS = ("AAPL,MSFT,NVDA,GOOGL,AMZN,META,AVGO,TSLA,AMD,NFLX,ORCL,CRM,ADBE,INTC,MU,QCOM,TXN,AMAT,LRCX,KLAC,"
              "PANW,CRWD,SNOW,SHOP,PLTR,UBER,ABNB,COIN,MSTR,SMCI,ARM,TSM,ASML,JPM,BAC,GS,MS,V,MA,PYPL,"
              "COST,WMT,HD,NKE,DIS,LLY,UNH,XOM,BA,CAT,APP,NBIS,IREN,CIFR,HIMS,OKLO,DUOL,MCD,LULU,SPY,QQQ")


def _to_ms(t):
    try:
        return int(float(t))
    except (TypeError, ValueError):
        import datetime as _dt
        return int(_dt.datetime.strptime(str(t)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=_dt.timezone.utc).timestamp() * 1000)


def _page_retry(sym, frame, end):
    for attempt in range(6):
        try:
            return broker.bars_page(sym, frame, 1200, end)
        except Exception as e:
            if "429" in str(e) or "TOO_MANY" in str(e):
                time.sleep(15 * (attempt + 1))
                continue
            raise
    raise RuntimeError("rate limited 6 times")


@app.get("/export/{secret}")
def export(secret: str, syms: str = TOP_STOCKS, tf: str = "D,240", pages: int = 4, pause: float = 2.5):
    """Download price history as a zip of CSVs (one per symbol and timeframe). Slow on purpose (rate limits)."""
    if not _ok(secret):
        raise HTTPException(status_code=404)
    import io, zipfile
    from fastapi.responses import StreamingResponse
    buf = io.BytesIO()
    log_lines = []
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for sym in [x.strip().upper() for x in syms.split(",") if x.strip()]:
            for frame in [x.strip() for x in tf.split(",") if x.strip()]:
                rows, end = [], None
                try:
                    for _ in range(max(1, pages)):
                        page = _page_retry(sym, frame, end)
                        time.sleep(pause)
                        new = [b for b in page if not rows or _to_ms(b["t"]) < _to_ms(rows[0]["t"])]
                        if not new:
                            break
                        rows = new + rows
                        end = _to_ms(new[0]["t"]) - 1
                        if len(page) < 50:
                            break
                    csv = "time,open,high,low,close,volume\n" + "".join(
                        f"{b['t']},{b['o']},{b['h']},{b['l']},{b['c']},{b['v']}\n" for b in rows)
                    z.writestr(f"{sym}_{'4H' if frame == '240' else 'D'}.csv", csv)
                    log_lines.append(f"{sym} {frame}: {len(rows)} bars from {rows[0]['t'] if rows else '-'}")
                except Exception as e:
                    log_lines.append(f"{sym} {frame}: ERROR {str(e)[:150]}")
        z.writestr("_export_log.txt", "\n".join(log_lines))
    buf.seek(0)
    return StreamingResponse(buf, media_type="application/zip",
                             headers={"Content-Disposition": "attachment; filename=flagtrader_data.zip"})


WATCHLIST = ("NBIS,GOOGL,IREN,CIFR,HD,INTC,MCD,BAC,MS,NKE,IGV,LULU,NFLX,MSFT,ORCL,TSLA,DUOL,MSTR,OKLO,HIMS,"
             "AAPL,META,COIN,AMZN,ADBE,AMD,UNH,LLY,RKLB,FXI,RIOT,QQQ,MU,PDD,SPY,PLTR,MARA,DIA,DIS,SMH,"
             "SMCI,NVO,NVDA,SPCX,BE,SNDK,IBM,CRWD,CELH,HOOD,CRWV,SKHY,NOW,APP,WDC,AAOI,NET,SNOW,ARM,ASTS,"
             "BABA,IONQ,CRM,JPM,UBER,APLD,WMT,AVGO,TSM,DELL,MRNA,SMR")


_h4 = {"running": False, "done": [], "errors": [], "total": 0, "current": "", "started": None, "finished": None}


def _h4_dir():
    d = os.path.join(os.path.dirname(os.path.abspath(config.DB_PATH)), "h4")
    os.makedirs(d, exist_ok=True)
    return d


def _h4_job(syms, start, fresh):
    import zipfile
    import alpaca_export
    d = _h4_dir()
    _h4.update(running=True, done=[], errors=[], total=len(syms), started=time.strftime("%H:%M:%S"), finished=None)
    try:
        for sym in syms:
            _h4["current"] = sym
            path = os.path.join(d, f"{sym}_4H.csv")
            if os.path.exists(path) and not fresh:      # resume: keep symbols already downloaded
                _h4["done"].append(sym)
                continue
            try:
                rows = alpaca_export.export_4h(sym, start)
                with open(path, "w") as f:
                    f.write("time,open,high,low,close,volume\n" + "".join(",".join(map(str, r)) + "\n" for r in rows))
                _h4["done"].append(sym)
            except Exception as e:
                _h4["errors"].append(f"{sym}: {str(e)[:160]}")
            time.sleep(0.3)
        with zipfile.ZipFile(os.path.join(d, "..", "flagtrader_4h.zip"), "w", zipfile.ZIP_DEFLATED) as z:
            for fn in sorted(os.listdir(d)):
                if fn.endswith(".csv"):
                    z.write(os.path.join(d, fn), fn)
            z.writestr("_export_log.txt", "\n".join([f"{len(_h4['done'])} symbols"] + _h4["errors"]))
    finally:
        _h4.update(running=False, current="", finished=time.strftime("%H:%M:%S"))


@app.get("/export4h/{secret}", response_class=HTMLResponse)
def export4h(secret: str, go: int = 0, fresh: int = 0, syms: str = WATCHLIST, start: str = "2022-10-01"):
    """4H history (Alpaca) for backtesting. Runs in the background so the browser never times out:
    open ?go=1 to start, this page refreshes itself, then click Download."""
    if not _ok(secret):
        raise HTTPException(status_code=404)
    if not config.ALPACA_KEY:
        raise HTTPException(status_code=400, detail="ALPACA_KEY / ALPACA_SECRET not set in Railway variables")
    if go and not _h4["running"]:
        lst = [x.strip().upper() for x in syms.split(",") if x.strip()]
        threading.Thread(target=_h4_job, args=(lst, start, bool(fresh)), daemon=True).start()
        time.sleep(0.5)
    zpath = os.path.join(_h4_dir(), "..", "flagtrader_4h.zip")
    ready = os.path.exists(zpath) and not _h4["running"]
    n, tot = len(_h4["done"]), _h4["total"]
    body = (f"<h2>4H data export</h2>"
            + (f"<p>Running… {n}/{tot} done · now: <b>{_h4['current']}</b> (started {_h4['started']})</p><meta http-equiv='refresh' content='5'>" if _h4["running"] else "")
            + (f"<p>Finished {_h4['finished'] or ''}. <a href='/export4h/{secret}/zip'><b>Download flagtrader_4h.zip</b></a></p>" if ready else "")
            + ("" if _h4["running"] else f"<p><a href='/export4h/{secret}?go=1'>{'Run again (adds missing symbols)' if ready else 'Start export'}</a></p>")
            + ("<p>Errors:<br>" + "<br>".join(_h4["errors"]) + "</p>" if _h4["errors"] else ""))
    return f"<html><body style='font-family:sans-serif;background:#0b0f14;color:#e5e7eb;padding:30px'>{body}</body></html>"


@app.get("/export4h/{secret}/zip")
def export4h_zip(secret: str):
    if not _ok(secret):
        raise HTTPException(status_code=404)
    from fastapi.responses import FileResponse
    zpath = os.path.join(_h4_dir(), "..", "flagtrader_4h.zip")
    if not os.path.exists(zpath):
        raise HTTPException(status_code=404, detail="not built yet - open /export4h/<secret>?go=1")
    return FileResponse(zpath, filename="flagtrader_4h.zip", media_type="application/zip")


@app.get("/dash/{secret}", response_class=HTMLResponse)
def dash(secret: str):
    if not _ok(secret):
        raise HTTPException(status_code=404)
    return dashboard.page(secret)
