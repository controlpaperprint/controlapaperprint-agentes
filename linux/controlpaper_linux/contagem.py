# -*- coding: utf-8 -*-
"""
Páginas e cor de um trabalho, lidos do PRÓPRIO DOCUMENTO no spool do CUPS
(o arquivo original que o programa mandou imprimir). Nada depende do driver.

Páginas:
  - PDF: pypdf (biblioteca Python pura); se falhar, Ghostscript.
  - PostScript: comentários DSC (%%Pages / %%Page:); se faltar, Ghostscript.
  - Texto: 60 linhas por página (padrão do texttopdf do CUPS) e quebra de página (\\f).
  - Imagem: 1 página.
  - Outros formatos: Ghostscript, se souber ler; senão 1 página.

Cor (vale para a política P&B/Colorida, igual ao DEVMODE no Windows):
  1) O que o programa pediu: print-color-mode / ColorModel = cinza/monocromático -> "pb".
  2) Pediu cor (ou não disse): o Ghostscript desenha cada página em baixa resolução e
     o agente procura pontos com cor de verdade (R, G e B diferentes). Preto e cinza,
     inclusive o "preto rico" que vem de RGB, não contam. Alguma página colorida -> "cor".
  3) Sem Ghostscript ou formato que ele não lê -> "desconhecido" (imprime e a
     medição pela rede, pelo contador da impressora, corrige depois - mesma
     decisão aprovada para o agente Windows).
"""
import io
import os
import re
import math
import shutil
import logging
import subprocess

TIPO_PB, TIPO_COR, TIPO_DESCONHECIDO = "pb", "cor", "desconhecido"
LIMIAR_COR = 0.0005          # cobertura mínima de C, M ou Y para considerar a página colorida
MAX_PAGINAS_INKCOV = 300     # documentos maiores não passam pela medição de tinta (tempo)
TEMPO_MAX_GS = 90            # segundos

_PALAVRAS_MONO = {"monochrome", "gray", "grey", "grayscale", "greyscale", "black", "kgray", "bi-level",
                  "process-monochrome", "auto-monochrome", "mono", "blackwhite", "black_white"}
_PALAVRAS_COR = {"color", "colour", "rgb", "cmyk", "cmy", "rgbw", "process-color", "auto"}


def _gs():
    return shutil.which("gs")


def _executar_gs(argumentos, timeout=TEMPO_MAX_GS):
    gs = _gs()
    if not gs:
        return None
    try:
        r = subprocess.run([gs, "-q", "-dSAFER", "-dBATCH", "-dNOPAUSE"] + argumentos,
                           capture_output=True, text=True, timeout=timeout)
        return r.stdout if r.returncode == 0 else None
    except Exception as e:
        logging.debug(f"[contagem] gs falhou: {e}")
        return None


def _cabecalho(caminho, n=8):
    try:
        with open(caminho, "rb") as f:
            return f.read(n)
    except OSError:
        return b""


def formato_real(caminho, declarado=None):
    """O formato declarado pelo programa às vezes é application/octet-stream:
    confere pelos primeiros bytes."""
    cab = _cabecalho(caminho, 8)
    if cab.startswith(b"%PDF"):
        return "application/pdf"
    if cab.startswith(b"%!"):
        return "application/postscript"
    if cab[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if cab.startswith(b"\x89PNG"):
        return "image/png"
    if cab[:2] in (b"\x1b%", b"\x1bE") or cab.startswith(b"\x1b%-12345X"):
        return "application/vnd.hp-pcl"
    if declarado and declarado != "application/octet-stream":
        return declarado
    try:
        with open(caminho, "rb") as f:
            amostra = f.read(4096)
        amostra.decode("utf-8")
        return "text/plain"
    except Exception:
        return declarado or "application/octet-stream"


# ---------------------------------------------------------------- páginas
def _paginas_pdf(caminho):
    try:
        from pypdf import PdfReader
        leitor = PdfReader(caminho, strict=False)
        if leitor.is_encrypted:
            try:
                leitor.decrypt("")
            except Exception:
                pass
        return len(leitor.pages)
    except Exception as e:
        logging.debug(f"[contagem] pypdf: {e}")
    saida = _executar_gs(["-dNODISPLAY", "-dNOSAFER", "-c",
                          f"({_escapar_ps(caminho)}) (r) file runpdfbegin pdfpagecount = quit"], timeout=60)
    try:
        return int((saida or "").strip().splitlines()[-1])
    except Exception:
        return None


def _escapar_ps(texto):
    return texto.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _paginas_ps(caminho):
    total_dsc, paginas = None, 0
    try:
        with open(caminho, "rb") as f:
            for linha in f:
                if linha.startswith(b"%%Pages:"):
                    m = re.match(rb"%%Pages:\s*(\d+)", linha)
                    if m:
                        total_dsc = int(m.group(1))
                elif linha.startswith(b"%%Page:"):
                    paginas += 1
    except OSError:
        return None
    if paginas:
        return paginas
    if total_dsc:
        return total_dsc
    tinta = tinta_por_pagina(caminho)   # o inkcov devolve uma linha por página
    return len(tinta) if tinta else None


def _paginas_texto(caminho):
    try:
        with open(caminho, "r", encoding="utf-8", errors="ignore") as f:
            conteudo = f.read()
    except OSError:
        return None
    total = 0
    for bloco in conteudo.split("\f"):
        linhas = bloco.count("\n") + (0 if bloco.endswith("\n") or not bloco else 1)
        total += max(math.ceil(linhas / 60), 1 if bloco.strip() else 0)
    return max(total, 1)


def contar_paginas(caminho, formato):
    if formato == "application/pdf":
        return _paginas_pdf(caminho)
    if formato == "application/postscript":
        return _paginas_ps(caminho)
    if formato.startswith("text/"):
        return _paginas_texto(caminho)
    if formato.startswith("image/"):
        return 1
    return None


# ---------------------------------------------------------------- cor
def cor_pedida(atributos):
    """'pb', 'cor' ou None (não informado) pelo que o programa pediu ao CUPS."""
    for nome in ("print-color-mode", "ColorModel", "output-mode", "ColorMode", "cm-color-mode"):
        valores = atributos.get(nome) or []
        for v in valores:
            v = str(v).strip().lower()
            if v in _PALAVRAS_MONO:
                return TIPO_PB
            if v in _PALAVRAS_COR:
                return TIPO_COR
    return None


def tinta_por_pagina(caminho):
    """Lista de (c, m, y, k) por página, pelo Ghostscript (inkcov), ou None.
    Usada só para CONTAR páginas de PostScript sem comentários DSC."""
    saida = _executar_gs(["-o", "-", "-sDEVICE=inkcov", f"-dLastPage={MAX_PAGINAS_INKCOV}", caminho])
    if saida is None:
        return None
    paginas = []
    for linha in saida.splitlines():
        m = re.match(r"\s*([\d.]+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)\s+CMYK", linha)
        if m:
            paginas.append(tuple(float(x) for x in m.groups()))
    return paginas or None


DPI_AMOSTRA = 24          # resolução da amostra (rápido e suficiente para ver cor)
SATURACAO_MINIMA = 40     # diferença mínima entre R, G e B (0-255) para um ponto ser "colorido"
PONTOS_MINIMOS = 3        # pontos coloridos para a página contar como colorida (ignora ruído)


def _paginas_ppm(dados):
    """Separa as imagens PPM (P6) que o Ghostscript gera, uma por página."""
    pos, n = 0, len(dados)
    while pos < n:
        if dados[pos:pos + 2] != b"P6":
            break
        campos, i = [], pos + 2
        while len(campos) < 3 and i < n:
            while i < n and dados[i:i + 1].isspace():
                i += 1
            if dados[i:i + 1] == b"#":
                while i < n and dados[i:i + 1] not in (b"\n", b"\r"):
                    i += 1
                continue
            ini = i
            while i < n and not dados[i:i + 1].isspace():
                i += 1
            campos.append(int(dados[ini:i]))
        i += 1  # um espaço depois do maxval
        largura, altura, _maximo = campos
        tamanho = largura * altura * 3
        yield dados[i:i + tamanho]
        pos = i + tamanho


def _pagina_colorida(pixels):
    coloridos = 0
    for j in range(0, len(pixels) - 2, 3):
        r, g, b = pixels[j], pixels[j + 1], pixels[j + 2]
        if max(r, g, b) - min(r, g, b) > SATURACAO_MINIMA:
            coloridos += 1
            if coloridos >= PONTOS_MINIMOS:
                return True
    return False


def paginas_coloridas(caminho):
    """Lista True/False por página (tem cor de verdade?), ou None se o Ghostscript não leu.
    Preto e cinza (inclusive o "preto rico" que vem de RGB) não contam como cor."""
    gs = _gs()
    if not gs:
        return None
    try:
        r = subprocess.run([gs, "-q", "-dSAFER", "-dBATCH", "-dNOPAUSE", "-sDEVICE=ppmraw", f"-r{DPI_AMOSTRA}",
                            f"-dLastPage={MAX_PAGINAS_INKCOV}", "-o", "-", caminho],
                           capture_output=True, timeout=TEMPO_MAX_GS)
        if r.returncode != 0 or not r.stdout:
            return None
        return [_pagina_colorida(p) for p in _paginas_ppm(r.stdout)] or None
    except Exception as e:
        logging.debug(f"[contagem] amostra de cor falhou: {e}")
        return None


def medir_cor(caminho, formato, atributos):
    pedida = cor_pedida(atributos)
    if pedida == TIPO_PB:
        return TIPO_PB, 0
    if formato.startswith("text/"):
        return TIPO_PB, 0          # texto puro sai sempre em preto
    if formato not in ("application/pdf", "application/postscript") or not _gs():
        return (TIPO_COR if pedida == TIPO_COR else TIPO_DESCONHECIDO), None
    paginas = paginas_coloridas(caminho)
    if not paginas:
        return (TIPO_COR if pedida == TIPO_COR else TIPO_DESCONHECIDO), None
    coloridas = sum(1 for p in paginas if p)
    return (TIPO_COR if coloridas else TIPO_PB), coloridas


# ---------------------------------------------------------------- trabalho completo
def analisar_documentos(arquivos, atributos):
    """arquivos: caminhos dos documentos do trabalho (d00001-001, d00001-002...).
    Retorna dict(paginas, tipo, paginas_coloridas, formatos). Cópias já multiplicadas."""
    declarado = None
    for nome in ("document-format", "document-format-detected"):
        v = atributos.get(nome)
        if v:
            declarado = str(v[0])
    try:
        copias = max(int((atributos.get("copies") or [1])[0] or 1), 1)
    except (TypeError, ValueError):
        copias = 1
    total, tipos, coloridas, formatos = 0, [], 0, []
    for caminho in arquivos:
        formato = formato_real(caminho, declarado)
        formatos.append(formato)
        p = contar_paginas(caminho, formato) or 1
        total += p
        tipo, col = medir_cor(caminho, formato, atributos)
        tipos.append(tipo)
        coloridas += col or 0
    if not arquivos:
        total, tipos = 1, [TIPO_DESCONHECIDO]
    if TIPO_COR in tipos:
        tipo_final = TIPO_COR
    elif tipos and all(t == TIPO_PB for t in tipos):
        tipo_final = TIPO_PB
    else:
        tipo_final = TIPO_DESCONHECIDO
    return {"paginas": max(total, 1) * copias, "tipo": tipo_final,
            "paginas_coloridas": coloridas * copias, "formatos": formatos, "copias": copias}
