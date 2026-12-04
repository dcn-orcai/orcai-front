import os
import secrets
from datetime import datetime
from pathlib import Path
from typing import Annotated
from urllib.parse import quote, unquote, urlsplit
from zoneinfo import ZoneInfo

import httpx
from fastapi import FastAPI, Form, Request, UploadFile
from fastapi.responses import PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

BACK = os.environ.get("BACK_URL", "http://orcai-api:8080")
FRONT = os.environ.get("FRONT_URL", "http://localhost:8800").rstrip("/")
KEY = os.environ.get("INTERNAL_KEY", "local-internal-key")
PRODUCTION = os.environ.get("ENVIRONMENT", "local") == "production"
CONTACT = os.environ.get("CONTACT_EMAIL", "")
SECURE = FRONT.startswith("https://")
COOKIE = "__Host-orcai" if SECURE else "orcai"
if PRODUCTION and (not SECURE or KEY.startswith("local-")):
    raise SystemExit("Em produção, use HTTPS em FRONT_URL e uma INTERNAL_KEY própria.")

HERE = Path(__file__).parent
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
pages = Jinja2Templates(directory=HERE / "templates")
http = httpx.Client(base_url=BACK, timeout=60, trust_env=False)
Field = Annotated[str, Form()]


def when(iso: str | None) -> str:
    if not iso:
        return "nunca"
    return datetime.fromisoformat(iso).astimezone(ZoneInfo("America/Sao_Paulo")).strftime("%d/%m/%Y %H:%M")


pages.env.filters["quando"] = when


class BackError(Exception):
    def __init__(self, status: int, message: str):
        self.status, self.message = status, message


def call(request: Request, method: str, path: str, raw=False, **kw):
    headers = {"X-Internal-Key": KEY, "X-Client-IP": request.client.host if request.client else "?"}
    if token := request.cookies.get(COOKIE):
        headers["Authorization"] = f"Bearer {token}"
    try:
        r = http.request(method, "/api" + path, headers=headers, **kw)
    except httpx.HTTPError:
        raise BackError(503, "O serviço está indisponível. Tente de novo em instantes.")
    if r.status_code >= 400:
        try:
            message = r.json().get("error", "Não foi possível concluir a ação.")
        except ValueError:
            message = "Não foi possível concluir a ação."
        raise BackError(r.status_code, message)
    return r if raw else r.json()


def get(request, path, **kw):
    return call(request, "GET", path, **kw)


def post(request, path, **body):
    return call(request, "POST", path, json=body)


def page(request: Request, template: str, status=200, **ctx):
    message = request.query_params.get("ok", "")
    ctx = {"ok": MESSAGES.get(message), "erro": None, "logado": COOKIE in request.cookies} | ctx
    return pages.TemplateResponse(request, template, ctx, status_code=status)


def go(path: str, ok: str = ""):
    return RedirectResponse(path + (f"?ok={ok}" if ok else ""), 303)


MESSAGES = {
    "senha": "Senha alterada. Entre com a nova senha.", "email": "Se a conta existir, o link chega ao seu e-mail em instantes.",
    "criado": "Arquivo criado.", "renomeado": "Nome alterado.", "duplicado": "Arquivo duplicado.",
    "lixeira": "Arquivo movido para a lixeira.", "recuperado": "Arquivo recuperado.", "apagado": "Arquivo apagado.",
    "versao": "Versão salva.", "restaurado": "Versão restaurada.", "imagem": "Imagem enviada.",
    "semimagem": "Imagem removida.", "revogado": "Acesso revogado.", "conta": "Conta e dados excluídos.",
}


def with_session(response, token: str):
    response.set_cookie(COOKIE, token, max_age=30 * 86400, httponly=True, secure=SECURE, samesite="lax", path="/")
    return response


def safe_next(path: str) -> str:
    ok = path.startswith("/autorizar?pedido=") or path.startswith("/arquivos")
    return path if ok and "\\" not in path and "//" not in path else "/arquivos"


@app.middleware("http")
async def protect(request: Request, call_next):
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        if origin != FRONT:
            return PlainTextResponse("Origem inválida.", 403)
        # Imagens têm até 5 MB. O resto é bem menor.
        try:
            size = int(request.headers.get("content-length", "-1"))
        except ValueError:
            size = -1
        if not 0 <= size <= 6_000_000:
            return PlainTextResponse("O envio passa do limite de 5 MB.", 413)
    response = await call_next(request)
    h = response.headers
    # form-action não entra: depois da autorização, o formulário volta para o endereço do cliente MCP.
    h["Content-Security-Policy"] = ("default-src 'none'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
                                    "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
    h["X-Content-Type-Options"] = "nosniff"
    h["Referrer-Policy"] = "same-origin"
    if SECURE:
        h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if not request.url.path.startswith("/static"):
        h.setdefault("Cache-Control", "private, no-store")
    return response


def auto_login(request: Request):
    """Com o login desligado, abre a sessão da conta única e repete a página pedida."""
    if request.method != "GET" or request.url.path.endswith("/estado") or request.headers.get("host") != urlsplit(FRONT).netloc:
        return None
    try:
        token = post(request, "/auto-login")["token"]
    except BackError:
        return None
    here = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    return with_session(RedirectResponse(here if not here.startswith("//") else "/", 303), token)


@app.exception_handler(BackError)
def on_back_error(request: Request, e: BackError):
    if e.status == 401:
        entered = auto_login(request)
        if entered:
            return entered
        here = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        target = "/entrar" + (f"?voltar={quote(here, safe='')}" if request.method == "GET" and here != "/" else "")
        response = RedirectResponse(target, 303)
        response.delete_cookie(COOKIE, path="/", secure=SECURE, httponly=True)
        return response
    back = request.headers.get("referer", "")
    back = urlsplit(back).path if back.startswith(FRONT + "/") else "/arquivos"
    return page(request, "erro.html", e.status, mensagem=e.message, voltar=back)


@app.get("/saude")
def health():
    return {"ok": True}


@app.get("/")
def home(request: Request):
    if COOKIE in request.cookies or get(request, "/config")["auto_login"]:
        return go("/arquivos")
    return page(request, "inicio.html")


@app.get("/privacidade")
def privacy(request: Request):
    return page(request, "privacidade.html", contato=CONTACT)


# ---------- Conta ----------
def form_page(request, template, status=200, **ctx):
    cfg = get(request, "/config")
    return page(request, template, status, **({"google": cfg["google"], "auto": cfg["auto_login"]} | ctx))


@app.get("/entrar")
def login_page(request: Request, voltar: str = ""):
    return form_page(request, "entrar.html", voltar=safe_next(voltar))


@app.post("/entrar")
def login(request: Request, email: Field, senha: Field, voltar: Annotated[str, Form()] = ""):
    try:
        token = post(request, "/login", email=email, password=senha)["token"]
    except BackError as e:
        return form_page(request, "entrar.html", e.status, erro=e.message, email=email, voltar=safe_next(voltar))
    return with_session(go(safe_next(voltar)), token)


@app.get("/cadastro")
def register_page(request: Request, voltar: str = ""):
    return form_page(request, "cadastro.html", voltar=safe_next(voltar))


@app.post("/cadastro")
def register(request: Request, email: Field, senha: Field, voltar: Annotated[str, Form()] = ""):
    try:
        token = post(request, "/register", email=email, password=senha)["token"]
    except BackError as e:
        return form_page(request, "cadastro.html", e.status, erro=e.message, email=email, voltar=safe_next(voltar))
    return with_session(go(safe_next(voltar)), token)


@app.post("/sair")
def logout(request: Request):
    post(request, "/logout")
    response = go("/entrar")
    response.delete_cookie(COOKIE, path="/", secure=SECURE, httponly=True)
    return response


@app.get("/recuperar-senha")
def forgot_page(request: Request):
    return page(request, "recuperar.html")


@app.post("/recuperar-senha")
def forgot(request: Request, email: Field):
    post(request, "/password/forgot", email=email)
    return go("/recuperar-senha", "email")


@app.get("/nova-senha")
def reset_page(request: Request):
    return page(request, "nova_senha.html")  # o token vem no fragmento e não chega aos logs


@app.post("/nova-senha")
def reset(request: Request, senha: Field, token: Annotated[str, Form()] = ""):
    try:
        post(request, "/password/reset", token=token, password=senha)
    except BackError as e:
        return page(request, "nova_senha.html", e.status, erro=e.message, token=token)
    return go("/entrar", "senha")


@app.get("/google")
def google(request: Request, voltar: str = ""):
    state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    response = RedirectResponse(get(request, "/google/url", params={"state": state, "nonce": nonce})["url"], 303)
    response.set_cookie("orcai_google", f"{state}|{nonce}|{quote(safe_next(voltar), safe='')}", max_age=600,
                        httponly=True, secure=SECURE, samesite="lax", path="/google")
    return response


@app.get("/google/retorno")
def google_return(request: Request, code: str = "", state: str = ""):
    parts = request.cookies.get("orcai_google", "").split("|")
    if len(parts) != 3 or not code or not secrets.compare_digest(parts[0].encode(), state.encode()):
        raise BackError(400, "Não foi possível entrar com o Google. Tente de novo.")
    token = post(request, "/google/login", code=code, nonce=parts[1])["token"]
    response = with_session(go(safe_next(unquote(parts[2]))), token)
    response.delete_cookie("orcai_google", path="/google")
    return response


@app.get("/conta")
def account(request: Request):
    return page(request, "conta.html", eu=get(request, "/me"))


@app.get("/conta/dados")
def account_export(request: Request):
    return download(request, "/me/export", "zip")


@app.post("/conta/excluir")
def account_delete(request: Request, confirmacao: Field):
    try:
        post(request, "/me/delete", confirmation=confirmacao)
    except BackError as e:
        if e.status == 401:
            raise
        return page(request, "conta.html", e.status, eu=get(request, "/me"), erro=e.message)
    response = go("/entrar", "conta")
    response.delete_cookie(COOKIE, path="/", secure=SECURE, httponly=True)
    return response


# ---------- Clientes MCP ----------
@app.get("/conexoes")
def connections(request: Request):
    return page(request, "conexoes.html", conexoes=get(request, "/grants"), mcp=get(request, "/config")["mcp_url"])


@app.post("/conexoes/revogar")
def revoke(request: Request, id: Field):
    post(request, "/grants/revoke", id=id)
    return go("/conexoes", "revogado")


@app.get("/autorizar")
def authorize_page(request: Request, pedido: str = ""):
    info = get(request, "/oauth/request/" + quote(pedido, safe=""))
    uri = urlsplit(info["redirect_uri"])
    return page(request, "autorizar.html", pedido=pedido, cliente=info["name"], identidade=info["identity"],
                destino=uri.netloc or uri.scheme, local=uri.hostname in ("localhost", "127.0.0.1", "::1"),
                eu=get(request, "/me"))


@app.post("/autorizar")
def authorize(request: Request, pedido: Field, decisao: Field):
    return RedirectResponse(post(request, "/oauth/decision", id=pedido, allow=decisao == "permitir")["url"], 303)


# ---------- Arquivos ----------
@app.get("/arquivos")
def files(request: Request, q: str = ""):
    cfg = get(request, "/config")
    return page(request, "arquivos.html", arquivos=get(request, "/files", params={"q": q}), q=q,
                templates=cfg["templates"], mcp=cfg["mcp_url"], conexoes=get(request, "/grants"))


@app.post("/arquivos")
def create(request: Request, nome: Field, template: Field):
    f = post(request, "/files", name=nome, template=template)
    return go(f"/arquivos/{f['id']}")


@app.get("/lixeira")
def trash_page(request: Request):
    return page(request, "lixeira.html", arquivos=get(request, "/files", params={"trashed": True}))


def fp(fid: str, rest="") -> str:
    return f"/files/{quote(fid, safe='')}{rest}"


@app.get("/arquivos/{fid}")
def file_page(request: Request, fid: str):
    return page(request, "arquivo.html", f=get(request, fp(fid)))


@app.get("/arquivos/{fid}/estado")
def state(request: Request, fid: str):
    try:
        return get(request, fp(fid, "/state"))
    except BackError as e:
        return Response(status_code=e.status)


@app.get("/arquivos/{fid}/paginas/{n}.png")
def page_image(request: Request, fid: str, n: int):
    try:
        r = get(request, fp(fid, f"/pages/{n}"), raw=True)
    except BackError as e:
        return Response(status_code=e.status)
    return Response(r.content, media_type="image/png")


def download(request, path, ext):
    r = get(request, path, raw=True)
    name = r.headers.get("X-Filename", "orcamento")
    return Response(r.content, media_type=r.headers["content-type"],
                    headers={"Content-Disposition": f'attachment; filename="{name}.{ext}"'})


@app.get("/arquivos/{fid}/pdf")
def pdf(request: Request, fid: str):
    return download(request, fp(fid, "/pdf"), "pdf")


@app.get("/arquivos/{fid}/typst")
def source(request: Request, fid: str):
    return download(request, fp(fid, "/source"), "zip")


@app.post("/arquivos/{fid}/renomear")
def rename(request: Request, fid: str, nome: Field):
    post(request, fp(fid, "/rename"), name=nome)
    return go(f"/arquivos/{fid}", "renomeado")


@app.post("/arquivos/{fid}/duplicar")
def duplicate(request: Request, fid: str):
    f = post(request, fp(fid, "/duplicate"))
    return go(f"/arquivos/{f['id']}", "duplicado")


@app.post("/arquivos/{fid}/excluir")
def trash(request: Request, fid: str):
    post(request, fp(fid, "/trash"))
    return go("/arquivos", "lixeira")


@app.post("/arquivos/{fid}/recuperar")
def untrash(request: Request, fid: str):
    post(request, fp(fid, "/untrash"))
    return go("/lixeira", "recuperado")


@app.post("/arquivos/{fid}/apagar")
def purge(request: Request, fid: str):
    post(request, fp(fid, "/purge"))
    return go("/lixeira", "apagado")


@app.post("/arquivos/{fid}/versoes")
def save_version(request: Request, fid: str, nome: Field):
    post(request, fp(fid, "/versions"), name=nome)
    return go(f"/arquivos/{fid}", "versao")


@app.post("/arquivos/{fid}/restaurar")
def restore(request: Request, fid: str, versao: Field):
    post(request, fp(fid, "/versions/restore"), id=versao)
    return go(f"/arquivos/{fid}", "restaurado")


@app.post("/arquivos/{fid}/imagens")
def upload(request: Request, fid: str, imagem: UploadFile):
    call(request, "POST", fp(fid, "/assets"), files={"image": (imagem.filename or "imagem", imagem.file.read())})
    return go(f"/arquivos/{fid}", "imagem")


@app.post("/arquivos/{fid}/imagens/remover")
def remove_image(request: Request, fid: str, nome: Field):
    post(request, fp(fid, f"/assets/{quote(nome, safe='')}/remove"))
    return go(f"/arquivos/{fid}", "semimagem")
