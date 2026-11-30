# -*- coding: utf-8 -*-
"""
Teste de integração do agente Linux com CUPS de verdade (rodar como root numa máquina/
contêiner de teste com cups, ghostscript e os usuários 'controlpaper' e 'ana').

  python3 teste_integracao.py estacao
  python3 teste_integracao.py servidor
"""
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

AQUI = os.path.dirname(os.path.abspath(__file__))
LINUX = os.path.dirname(AQUI)
RAIZ = os.path.dirname(LINUX)
DESTINO = "/opt/cptest"
# CP_BINARIO=/opt/controlpaper/controlpaper testa o binário do pacote no lugar do código-fonte
BINARIO = os.environ.get("CP_BINARIO", "")
CMD_AGENTE = BINARIO or "python3 -c \"import sys; from controlpaper_linux.principal import main; sys.exit(main())\""
ARGS_AGENTE = [BINARIO] if BINARIO else [sys.executable, "-c", "import sys; from controlpaper_linux.principal import main; sys.exit(main())"]
PORTA = 8799
BASE = f"http://127.0.0.1:{PORTA}"
SEGREDO = os.environ.get("CP_SEGREDO_TESTE", "segredo-de-teste-linux-0123456789abcdef")
DOCS = "/tmp/docs"
sys.path.insert(0, DESTINO)

resultados = []


def ok(nome, condicao, detalhe=""):
    resultados.append((nome, bool(condicao)))
    print(f"[{'OK' if condicao else 'FALHA'}] {nome}" + (f"  ({detalhe})" if detalhe and not condicao else ""))


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)


def esperar(cond, limite=30, passo=0.5):
    fim = time.time() + limite
    while time.time() < fim:
        try:
            v = cond()
            if v:
                return v
        except Exception:
            pass
        time.sleep(passo)
    return None


def estado_portal():
    return json.loads(urllib.request.urlopen(BASE + "/__teste/estado").read())


def mudar_portal(**kw):
    req = urllib.request.Request(BASE + "/__teste/estado", data=json.dumps(kw).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req).read()


def estado_job(jid):
    from controlpaper_linux.ipp import ClienteCups
    a = ClienteCups(usuario="root").atributos_trabalho(jid)
    return (a.get("job-state") or [None])[0]


def imprimir(usuario, arquivo, fila="teste", extra=""):
    r = sh(f"su {usuario} -c \"lp -d {fila} {extra} {arquivo}\"")
    try:
        return int(r.stdout.split("-")[-1].split()[0])
    except Exception:
        print(r.stdout, r.stderr)
        return None


def preparar_cups():
    sh("pkill -x cupsd")
    time.sleep(1)
    if os.path.exists("/etc/cups/cupsd.conf.orig"):
        shutil.copy("/etc/cups/cupsd.conf.orig", "/etc/cups/cupsd.conf")
    from controlpaper_linux.cups_politica import configurar
    assert configurar(reiniciar=False) == 0
    os.makedirs("/run/cups", exist_ok=True)
    sh("cupsd")
    time.sleep(2)
    sh("cancel -a -x 2>/dev/null")
    sh("lpadmin -p colorida -E -v socket://127.0.0.1:9100 -m lsb/usr/cupsfilters/pxlcolor.ppd")
    for fila in ("teste", "livre", "colorida"):
        sh(f"lpadmin -p {fila} -o job-hold-until-default=no-hold -o printer-op-policy=default")
    sh("lpadmin -p livre -o printer-is-shared=false")
    sh("lpadmin -p teste -o printer-is-shared=true")


def preparar_codigo():
    shutil.rmtree(DESTINO, ignore_errors=True)
    os.makedirs(DESTINO)
    shutil.copytree(os.path.join(LINUX, "controlpaper_linux"), os.path.join(DESTINO, "controlpaper_linux"),
                    ignore=shutil.ignore_patterns("__pycache__"))
    for nome in ("politica_impressao.py", "snmp_rede.py", "servidor_nucleo.py", "medidor_cor.py"):
        shutil.copy(os.path.join(LINUX, "compartilhado", nome), DESTINO)
    shutil.copy(os.path.join(AQUI, "sessao_teste.py"), DESTINO)
    sh(f"chmod -R a+rX {DESTINO}")
    shutil.rmtree("/tmp/cpt", ignore_errors=True)
    for p in ("estado", "log", "run", "config"):
        os.makedirs(f"/tmp/cpt/{p}")
    os.makedirs("/tmp/cpt/sessoes")
    os.chmod("/tmp/cpt/sessoes", 0o1777)
    sh("chown -R controlpaper:controlpaper /tmp/cpt/estado /tmp/cpt/log /tmp/cpt/run; chmod 755 /tmp/cpt /tmp/cpt/run")


def env_servico(modo):
    with open("/tmp/cpt/config/agente.conf", "w") as f:
        f.write(f"MODO={modo}\n")
    return {"CP_PORTAL_URL": BASE, "CP_AGENT_SECRET": SEGREDO, "CP_PASTA_ESTADO": "/tmp/cpt/estado",
            "CP_PASTA_LOG": "/tmp/cpt/log", "CP_PASTA_RUN": "/tmp/cpt/run", "CP_PASTA_CONFIG": "/tmp/cpt/config",
            "CP_INTERVALO_FILAS": "3", "CP_ESPERA_SESSAO": "4", "CP_INTERVALO_ROTINAS": "5", "CP_SEM_GEO": "1",
            "PYTHONPATH": DESTINO, "PYTHONDONTWRITEBYTECODE": "1"}


def iniciar_servico(modo):
    env = env_servico(modo)
    linha_env = " ".join(f"{k}={v}" for k, v in env.items())
    return subprocess.Popen(f"su -s /bin/bash controlpaper -c 'cd {DESTINO} && env {linha_env} "
                            f"{CMD_AGENTE} servico'",
                            shell=True, stdout=open("/tmp/cpt/servico.out", "w"), stderr=subprocess.STDOUT)


def iniciar_sessao(usuario):
    return subprocess.Popen(f"su {usuario} -c 'cd {DESTINO} && CP_SOCKET_SESSAO=/tmp/cpt/run/sessao.sock python3 sessao_teste.py'",
                            shell=True)


def regra_sessao(usuario, **regra):
    caminho = f"/tmp/cpt/sessoes/regra_{usuario}.json"
    with open(caminho, "w") as f:
        json.dump(regra, f)
    os.chmod(caminho, 0o644)


def eventos(usuario):
    try:
        with open(f"/tmp/cpt/sessoes/eventos_{usuario}.jsonl") as f:
            return [json.loads(l) for l in f if l.strip()]
    except FileNotFoundError:
        return []


def op_sessao(usuario, op, dados=None):
    r = sh(f"su {usuario} -c 'cd {DESTINO} && CP_SOCKET_SESSAO=/tmp/cpt/run/sessao.sock python3 sessao_teste.py op {op} "
           f"\"{json.dumps(dados or {}).replace(chr(34), chr(92) + chr(34))}\"'")
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:
        return {"erro": r.stdout + r.stderr}


def filas_ok(nomes):
    from controlpaper_linux.cups_controle import ControleCups
    from controlpaper_linux.ipp import ClienteCups
    filas = {f["nome"]: f for f in ControleCups(ClienteCups(usuario="root")).filas()}
    return all(filas[n]["retida"] and filas[n]["politica"] == "controlpaper" for n in nomes)


def iniciar_portal():
    return subprocess.Popen([sys.executable, os.path.join(AQUI, "portal_simulado.py"), str(PORTA)])


# ============================================================================ ESTAÇÃO
def testes_estacao():
    portal = iniciar_portal()
    time.sleep(1)
    serv = iniciar_servico("estacao")
    sessao = None
    try:
        ok("serviço sem root colocou as duas filas sob controle (retenção + política)", esperar(lambda: filas_ok(["teste", "livre", "colorida"]), 20))
        st = esperar(lambda: json.load(open("/tmp/cpt/run/estado.json")), 10) or {}
        ok("estado publicado (modo estação, política no CUPS)", st.get("modo") == "estacao" and st.get("politica_cups"))

        # 1) sem login salvo e sem sessão gráfica -> cancela
        jid = imprimir("ana", f"{DOCS}/cinza.pdf")
        ok("sem login e sem sessão: trabalho cancelado", esperar(lambda: estado_job(jid) == 7, 20), estado_job(jid))

        # 2) usuário tenta liberar a própria impressão retida por fora do agente
        regra_sessao("ana", acao="credenciais", email="ana@empresa.com", senha="Senha#Forte1")
        sessao = iniciar_sessao("ana")
        time.sleep(1.5)
        jid = imprimir("ana", f"{DOCS}/cinza.pdf")
        r = sh(f"su ana -c 'lp -i teste-{jid} -H resume'")
        ok("usuário NÃO consegue liberar o próprio trabalho retido (Forbidden)", "Forbidden" in (r.stdout + r.stderr), r.stdout + r.stderr)

        # 3) login pela sessão -> libera e registra no portal
        ok("login pela tela da sessão: trabalho LIBERADO e impresso", esperar(lambda: estado_job(jid) == 9, 30), estado_job(jid))
        p = estado_portal()
        logs = [l for l in p["print_logs"] if l.get("username") == "ana@empresa.com"]
        ok("print_log enviado (os_type linux, 3 páginas, máquina)", logs and logs[-1]["os_type"] == "linux"
           and logs[-1]["pages_printed"] == 3 and logs[-1]["id_hd"].startswith(("MID-", "HD-")), logs[-1:] if logs else p["print_logs"])
        ok("cota descontada no portal (incrementar_qtde_impressoes)", any(i["p_paginas"] == 3 for i in p["incrementos"]))
        ok("instalação registrada com sistema=linux", any(i.get("sistema") == "linux" for i in p["instalacoes"]))
        ev = eventos("ana")
        ok("tela de login apareceu só para a dona do trabalho", any(e["evento"] == "pedir_login" for e in ev))

        # 4) segunda impressão: automática, sem tela
        n_pedidos = len([e for e in eventos("ana") if e["evento"] == "pedir_login"])
        jid = imprimir("ana", f"{DOCS}/cinza.pdf", extra="-n 2")
        ok("2ª impressão automática (sem pedir login de novo)", esperar(lambda: estado_job(jid) == 9, 30)
           and len([e for e in eventos("ana") if e["evento"] == "pedir_login"]) == n_pedidos)
        ok("cópias contadas (2 cópias x 3 páginas = 6)", esperar(lambda: any(l["pages_printed"] == 6 for l in estado_portal()["print_logs"]), 10))
        ok("aviso de sucesso chegou ao app da sessão", esperar(lambda: any(e["evento"] == "aviso" and e["sucesso"] for e in eventos("ana")), 10))

        # 5) política: sem permissão de cor
        mudar_portal(politica={"permite_cor": False})
        jid = imprimir("ana", f"{DOCS}/cor.pdf", fila="colorida")
        ok("PDF colorido BLOQUEADO para quem não pode cor", esperar(lambda: estado_job(jid) == 7, 30), estado_job(jid))
        ok("bloqueio registrado no portal (sem_permissao_cor)", esperar(lambda: any(b and b.get("motivo") == "sem_permissao_cor"
                                                                                       for b in estado_portal()["bloqueios"]), 10))
        ok("aviso de bloqueio no app da sessão", any(e["evento"] == "aviso" and not e["sucesso"] for e in eventos("ana")))
        jid = imprimir("ana", f"{DOCS}/misto_pb.pdf", fila="colorida")
        ok("PDF com texto preto RGB passa como P&B (não cobra cor)", esperar(lambda: estado_job(jid) == 9, 30), estado_job(jid))
        jid = imprimir("ana", f"{DOCS}/cor.pdf", fila="colorida", extra="-o print-color-mode=monochrome")
        ok("mesmo PDF colorido pedido em P&B (escolha do usuário): liberado", esperar(lambda: estado_job(jid) == 9, 30), estado_job(jid))
        mudar_portal(politica={"permite_cor": True})
        jid = imprimir("ana", f"{DOCS}/cor.pdf", fila="colorida")
        ok("com permissão de cor: PDF colorido liberado", esperar(lambda: estado_job(jid) == 9, 30), estado_job(jid))

        # 6) cota do grupo esgotada
        mudar_portal(saldo={"11111111-1111-1111-1111-111111111111": 0})
        jid = imprimir("ana", f"{DOCS}/cinza.pdf")
        ok("cota esgotada: trabalho cancelado", esperar(lambda: estado_job(jid) == 7, 30), estado_job(jid))
        mudar_portal(saldo={"11111111-1111-1111-1111-111111111111": 40})
        jid = imprimir("ana", f"{DOCS}/cinza.pdf")
        ok("saldo liberado no portal: volta a imprimir (cache atualizado)", esperar(lambda: estado_job(jid) == 9, 30), estado_job(jid))

        # 7) offline: portal fora do ar -> libera pelo cache e sincroniza depois
        portal.terminate()
        portal.wait()
        jid = imprimir("ana", f"{DOCS}/cinza.pdf")
        ok("SEM INTERNET: libera pelo saldo guardado", esperar(lambda: estado_job(jid) == 9, 40), estado_job(jid))
        portal = iniciar_portal()
        time.sleep(1)
        ok("internet de volta: log offline enviado sozinho", esperar(lambda: any(l.get("domain_name") is not None and l.get("print_time")
                                                                         for l in estado_portal()["print_logs"]), 30))

        # 8) fila nova adicionada depois entra no controle
        sh("lpadmin -p nova -E -v socket://127.0.0.1:9100 -m drv:///sample.drv/generpcl.ppd")
        ok("impressora nova entra no controle sozinha", esperar(lambda: filas_ok(["nova"]), 20))

        # 9) monitoramento: só papel cliente desativa
        r = op_sessao("ana", "monitoramento", {"ativar": False, "email": "ana@empresa.com", "senha": "Senha#Forte1"})
        ok("usuário comum NÃO desativa o monitoramento", r.get("ok") is False, r)
        r = op_sessao("ana", "monitoramento", {"ativar": False, "email": "gestor@empresa.com", "senha": "Gestor#Forte1"})
        ok("gestor (papel cliente) desativa o monitoramento", r.get("ok") is True, r)
        ok("monitoramento desativado: filas voltam ao padrão do CUPS",
           esperar(lambda: not filas_ok(["teste"]), 15))
        r = op_sessao("ana", "monitoramento", {"ativar": True, "email": "gestor@empresa.com", "senha": "Gestor#Forte1"})
        ok("reativado: filas voltam ao controle", r.get("ok") and esperar(lambda: filas_ok(["teste", "livre", "nova"]), 15))

        # 10) senha errada -> pede de novo; e histórico
        op_sessao("ana", "logout", {"email": "ana@empresa.com", "senha": "Senha#Forte1"})
        regra_sessao("ana", acao="credenciais", email="ana@empresa.com", senha="Senha#Forte1", errar_primeira=True)
        jid = imprimir("ana", f"{DOCS}/cinza.ps")
        ok("senha errada: a tela pede de novo e depois libera", esperar(lambda: estado_job(jid) == 9, 40), estado_job(jid))
        r = op_sessao("ana", "historico")
        ok("histórico para a tela 'Últimas impressões'", r.get("ok") and len(r.get("itens") or []) >= 3, r)
        r = op_sessao("ana", "sobre")
        ok("tela 'Sobre' com versão e usuário", r.get("ok") and any(i[0] == "Usuário logado" for i in r.get("itens", [])), r)

        # 11) segredos cifrados no banco local
        import sqlite3
        c = sqlite3.connect("/tmp/cpt/estado/estacao.db")
        linha = c.execute("SELECT senha_cifrada, refresh_token, access_token FROM usuarios_cache WHERE email='ana@empresa.com'").fetchone()
        ok("senha e tokens guardados cifrados (AES-GCM), nunca em texto", all(v is None or str(v).startswith("v1:") for v in linha)
           and "Senha#Forte1" not in open("/tmp/cpt/estado/estacao.db", "rb").read().decode("latin-1"))
        ok("chave da máquina com permissão 0600", oct(os.stat("/tmp/cpt/estado/chave-maquina").st_mode & 0o777) == "0o600")
        c.execute("UPDATE usuarios_cache SET saldo_cota = 9999 WHERE email='ana@empresa.com'")
        c.commit()
        portal.terminate()
        portal.wait()
        jid = imprimir("ana", f"{DOCS}/cinza.pdf")
        ok("saldo editado à mão no banco local + offline: NÃO libera", esperar(lambda: estado_job(jid) in (7, 4), 30) and
           esperar(lambda: estado_job(jid) != 9, 3), estado_job(jid))
    finally:
        for p in (serv, sessao, portal):
            if p:
                p.terminate()
        sh("pkill -f '[c]ontrolpaper_linux.principal'; pkill -f '[/]opt/controlpaper/controlpaper servico'; pkill -f '[s]essao_teste.py'")


# ============================================================================ SERVIDOR
def testes_servidor():
    portal = iniciar_portal()
    time.sleep(1)
    serv = iniciar_servico("servidor")
    try:
        ok("modo servidor: só a fila compartilhada entra no controle", esperar(lambda: filas_ok(["teste"]), 20) and not filas_ok(["livre"]))
        # registrar pelo socket como root (o que o 'sudo controlpaper registrar' faz)
        env = env_servico("servidor")
        r = subprocess.run(ARGS_AGENTE + [
                            "registrar", "CP-SRV-TESTE-0001"], capture_output=True, text=True, cwd=DESTINO, env=dict(os.environ, **env))
        ok("sudo controlpaper registrar CHAVE", r.returncode == 0 and "registrado" in r.stdout, r.stdout + r.stderr)
        p = estado_portal()["servidor"]
        ok("registro enviado com sistema=linux", p["registros"] and p["registros"][-1].get("sistema") == "linux")
        r = subprocess.run(ARGS_AGENTE + [
                            "registrar", "CHAVE-ERRADA"], capture_output=True, text=True, cwd=DESTINO, env=dict(os.environ, **env))
        ok("chave errada recusada com mensagem", r.returncode != 0 and "Não foi possível" in r.stdout, r.stdout)
        import sqlite3
        time.sleep(6)
        banco = open("/tmp/cpt/estado/servidor.db", "rb").read().decode("latin-1")
        ok("token do servidor guardado cifrado", "T" * 48 not in banco)
        if not esperar(lambda: os.path.exists("/tmp/cpt/run/estado.json") and json.load(open("/tmp/cpt/run/estado.json")).get("online"), 20):
            pass
        sh("id joao >/dev/null 2>&1 || useradd -m joao")
        jid = imprimir("joao", f"{DOCS}/cinza.pdf")
        ok("usuário vinculado (joao): LIBERADO pela API", esperar(lambda: estado_job(jid) == 9, 30), estado_job(jid))
        ok("log enviado à API do servidor", esperar(lambda: any(l.get("login") == "joao" and l.get("paginas") == 3
                                                                for l in estado_portal()["servidor"]["logs"]), 30))
        jid = imprimir("ana", f"{DOCS}/cinza.pdf")
        ok("usuário sem vínculo: BLOQUEADO", esperar(lambda: estado_job(jid) == 7, 30), estado_job(jid))
        ok("bloqueio enviado (usuario_sem_vinculo)", esperar(lambda: any(b.get("motivo") == "usuario_sem_vinculo"
                                                                         for b in estado_portal()["servidor"]["bloqueios_srv"]), 30))
        jid = imprimir("ana", f"{DOCS}/cinza.pdf", fila="livre")
        ok("fila NÃO compartilhada no servidor: imprime direto, sem controle", esperar(lambda: estado_job(jid) == 9, 20), estado_job(jid))
        # offline com cache
        portal.terminate()
        portal.wait()
        jid = imprimir("joao", f"{DOCS}/cinza.pdf")
        ok("SEM INTERNET: decide pela reserva do cache e libera", esperar(lambda: estado_job(jid) == 9, 40), estado_job(jid))
        portal = iniciar_portal()
        time.sleep(1)
        ok("internet de volta: log offline enviado", esperar(lambda: any(l.get("login") == "joao" for l in estado_portal()["servidor"]["logs"]), 40))
    finally:
        for p in (serv, portal):
            if p:
                p.terminate()
        sh("pkill -f '[c]ontrolpaper_linux.principal'; pkill -f '[/]opt/controlpaper/controlpaper servico'")


if __name__ == "__main__":
    modo = sys.argv[1] if len(sys.argv) > 1 else "estacao"
    preparar_codigo()
    preparar_cups()
    (testes_estacao if modo == "estacao" else testes_servidor)()
    falhas = [n for n, r in resultados if not r]
    print(f"\n{len(resultados) - len(falhas)}/{len(resultados)} OK")
    sys.exit(1 if falhas else 0)
