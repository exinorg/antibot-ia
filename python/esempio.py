"""Esempio minimo: pip install fastapi uvicorn && uvicorn esempio:app --port 8000"""
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, PlainTextResponse

import antibot_ia

app = FastAPI()
app.add_middleware(antibot_ia.AntibotMiddleware, always_open=("/contatti.html",))


@app.get("/", response_class=HTMLResponse)
def home():
    return "<!doctype html><title>ok</title><h1>Ciao, persona!</h1>"


@app.get("/robots.txt", response_class=PlainTextResponse)
def robots():
    return open("../pagine/robots.txt", encoding="utf-8").read()


@app.get("/antibot/stato")  # in un sito vero: solo per l'amministratore
def stato():
    return {"bans": antibot_ia.list_bans()}
