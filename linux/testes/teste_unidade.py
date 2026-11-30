# -*- coding: utf-8 -*-
"""
Testes de unidade do agente Linux (rodam no GitHub Actions, sem CUPS e sem root).

    python linux/testes/teste_unidade.py

Os testes completos com CUPS de verdade ficam em teste_integracao.py (precisam de root).
"""
import os
import sys
import shutil
import tempfile
import unittest
import subprocess

AQUI = os.path.dirname(os.path.abspath(__file__))
LINUX = os.path.dirname(AQUI)
TMP = tempfile.mkdtemp(prefix="cp-unidade-")
os.environ.update({"CP_PASTA_ESTADO": os.path.join(TMP, "estado"), "CP_PASTA_LOG": os.path.join(TMP, "log"),
                   "CP_PASTA_RUN": os.path.join(TMP, "run"), "CP_PASTA_CONFIG": os.path.join(TMP, "config"),
                   "CP_AGENT_SECRET": "x" * 40})
os.environ.pop("CREDENTIALS_DIRECTORY", None)
sys.path[:0] = [LINUX, os.path.join(LINUX, "compartilhado")]

from controlpaper_linux import ipp, cofre, cups_politica, atualizador, contagem, config  # noqa: E402

TEM_GS = bool(shutil.which("gs"))
TEM_GPG = bool(shutil.which("gpg") and shutil.which("gpgv"))


class TesteIPP(unittest.TestCase):
    def test_ida_e_volta(self):
        corpo = ipp.montar_pedido(0x000C, 7, [(ipp.TAG_URI, "printer-uri", "ipp://localhost/printers/x"),
                                              (ipp.TAG_NOME, "requesting-user-name", "ana")])
        versao, codigo, id_pedido, grupos = ipp.ler_mensagem(corpo)
        self.assertEqual(versao, (2, 0))
        self.assertEqual(codigo, 0x000C)
        self.assertEqual(id_pedido, 7)
        attrs = grupos[0][1]
        self.assertEqual(ipp.primeiro(attrs, "requesting-user-name"), "ana")
        self.assertEqual(ipp.primeiro(attrs, "printer-uri"), "ipp://localhost/printers/x")

    def test_mensagem_curta(self):
        with self.assertRaises(ValueError):
            ipp.ler_mensagem(b"\x02\x00")


class TesteCofre(unittest.TestCase):
    def setUp(self):
        self.pasta = tempfile.mkdtemp(dir=TMP)

    def test_cifra_e_abre(self):
        c = cofre.Cofre(os.path.join(self.pasta, "chave"))
        protegido = c.proteger_texto("senha-secreta")
        self.assertTrue(protegido.startswith("v1:"))
        self.assertNotIn("senha-secreta", protegido)
        self.assertEqual(c.abrir_texto(protegido), "senha-secreta")
        self.assertEqual(os.stat(os.path.join(self.pasta, "chave")).st_mode & 0o777, 0o600)

    def test_outra_maquina_nao_abre(self):
        a = cofre.Cofre(os.path.join(self.pasta, "a"))
        b = cofre.Cofre(os.path.join(self.pasta, "b"))
        self.assertIsNone(b.abrir_texto(a.proteger_texto("x")))
        with self.assertRaises(Exception):
            b.abrir(a.proteger("x"))

    def test_adulterado_nao_abre(self):
        c = cofre.Cofre(os.path.join(self.pasta, "chave"))
        p = c.proteger_texto("abc")
        meio = len(p) // 2
        adulterado = p[:meio] + ("A" if p[meio] != "A" else "B") + p[meio + 1:]
        self.assertIsNone(c.abrir_texto(adulterado))

    def test_credencial_systemd_tem_prioridade(self):
        cred = os.path.join(self.pasta, "cred")
        os.makedirs(cred)
        with open(os.path.join(cred, "chave-maquina"), "wb") as f:
            f.write(b"k" * 32)
        os.environ["CREDENTIALS_DIRECTORY"] = cred
        try:
            c1 = cofre.Cofre(os.path.join(self.pasta, "nao-usado"))
            p = c1.proteger_texto("y")
            self.assertFalse(os.path.exists(os.path.join(self.pasta, "nao-usado")))
            self.assertEqual(cofre.Cofre(os.path.join(self.pasta, "outro")).abrir_texto(p), "y")
        finally:
            os.environ.pop("CREDENTIALS_DIRECTORY", None)


class TestePoliticaCups(unittest.TestCase):
    BASE = "LogLevel warn\n<Policy default>\n</Policy>\n"

    def test_politica_idempotente(self):
        uma = cups_politica.com_politica(self.BASE)
        duas = cups_politica.com_politica(uma)
        self.assertEqual(uma, duas)
        self.assertEqual(uma.count(cups_politica.INICIO), 1)
        self.assertIn("<Policy controlpaper>", uma)

    def test_remover_volta_ao_original(self):
        self.assertEqual(cups_politica._sem_bloco(cups_politica.com_politica(self.BASE)), self.BASE)

    def test_usuario_nao_libera_o_proprio_trabalho(self):
        bloco = cups_politica.BLOCO_POLITICA
        for op in ("Release-Job", "Set-Job-Attributes", "CUPS-Move-Job"):
            self.assertIn(op, bloco)
        self.assertIn("@SYSTEM", bloco)

    def test_grupo(self):
        txt = "SystemGroup lpadmin root\n"
        com = cups_politica.com_grupo(txt, True)
        self.assertIn(cups_politica.GRUPO, com.split())
        self.assertEqual(cups_politica.com_grupo(com, True), com)
        self.assertEqual(cups_politica.com_grupo(com, False).split(), txt.split())


class TesteAtualizador(unittest.TestCase):
    def test_urls(self):
        ok = atualizador.url_permitida
        self.assertTrue(ok("https://abcd.supabase.co/storage/v1/object/public/agente/x.deb"))
        self.assertTrue(ok("https://app.controlpaper.com.br/x.rpm"))
        self.assertFalse(ok("http://abcd.supabase.co/x.deb"))
        self.assertFalse(ok("https://supabase.co.atacante.com/x.deb"))
        self.assertFalse(ok("https://evilsupabase.co/x.deb"))
        self.assertFalse(ok("https://app.controlpaper.com.br.evil.io/x.deb"))
        self.assertFalse(ok("file:///etc/passwd"))

    def test_versoes(self):
        t = atualizador.versao_tupla
        self.assertGreater(t("1.0.10"), t("1.0.9"))
        self.assertGreater(t("2.0.0"), t("1.99.99"))
        self.assertEqual(t("lixo"), (0,))

    @unittest.skipUnless(TEM_GPG, "gpg/gpgv não instalados")
    def test_assinatura(self):
        home = tempfile.mkdtemp(dir=TMP)
        os.chmod(home, 0o700)
        env = dict(os.environ, GNUPGHOME=home)
        rodar = lambda *a: subprocess.run(a, env=env, capture_output=True, check=True)  # noqa: E731
        rodar("gpg", "--batch", "--passphrase", "", "--quick-gen-key", "Teste <t@t>", "ed25519", "sign", "1d")
        chaveiro = os.path.join(home, "pub.gpg")
        with open(chaveiro, "wb") as f:
            f.write(subprocess.run(["gpg", "--export"], env=env, capture_output=True, check=True).stdout)
        pacote = os.path.join(home, "p.deb")
        with open(pacote, "wb") as f:
            f.write(b"conteudo do pacote")
        rodar("gpg", "--batch", "--armor", "--detach-sign", "-o", pacote + ".asc", pacote)
        self.assertTrue(atualizador.assinatura_valida(pacote, pacote + ".asc", chaveiro))
        with open(pacote, "ab") as f:
            f.write(b"!")
        self.assertFalse(atualizador.assinatura_valida(pacote, pacote + ".asc", chaveiro))


class TesteContagem(unittest.TestCase):
    def _arquivo(self, nome, dados):
        caminho = os.path.join(TMP, nome)
        with open(caminho, "wb") as f:
            f.write(dados)
        return caminho

    def test_pdf_com_copias(self):
        from pypdf import PdfWriter
        w = PdfWriter()
        for _ in range(3):
            w.add_blank_page(595, 842)
        caminho = os.path.join(TMP, "tres.pdf")
        with open(caminho, "wb") as f:
            w.write(f)
        r = contagem.analisar_documentos([caminho], {"document-format": ["application/pdf"], "copies": [2]})
        self.assertEqual(r["paginas"], 6)
        self.assertEqual(r["tipo"], "pb")

    def test_texto(self):
        caminho = self._arquivo("t.txt", ("linha\n" * 130).encode())
        r = contagem.analisar_documentos([caminho], {"document-format": ["text/plain"]})
        self.assertEqual(r["paginas"], 3)

    def test_cor_pedida(self):
        self.assertEqual(contagem.cor_pedida({"print-color-mode": ["monochrome"]}), "pb")
        self.assertEqual(contagem.cor_pedida({"ColorModel": ["RGB"]}), "cor")
        self.assertIsNone(contagem.cor_pedida({}))

    @unittest.skipUnless(TEM_GS, "ghostscript não instalado")
    def test_cor_real_no_documento(self):
        ps = ("%!PS-Adobe-3.0\n%%Pages: 2\n%%Page: 1 1\n0 0 0 setrgbcolor 50 50 300 300 rectfill showpage\n"
              "%%Page: 2 2\n1 0 0 setrgbcolor 50 50 300 300 rectfill showpage\n%%EOF\n").encode()
        caminho = self._arquivo("cor.ps", ps)
        r = contagem.analisar_documentos([caminho], {"document-format": ["application/postscript"]})
        self.assertEqual(r["paginas"], 2)
        self.assertEqual(r["tipo"], "cor")
        self.assertEqual(r["paginas_coloridas"], 1)

    @unittest.skipUnless(TEM_GS, "ghostscript não instalado")
    def test_preto_rgb_nao_e_cor(self):
        ps = b"%!PS-Adobe-3.0\n%%Pages: 1\n%%Page: 1 1\n0 0 0 setrgbcolor 50 50 300 300 rectfill 0.5 setgray 0 0 100 100 rectfill showpage\n%%EOF\n"
        r = contagem.analisar_documentos([self._arquivo("preto.ps", ps)], {"document-format": ["application/postscript"]})
        self.assertEqual(r["tipo"], "pb")


class TesteConfig(unittest.TestCase):
    def test_modo_padrao_e_gravacao(self):
        self.assertIn(config.ler_configuracao().get("MODO", "estacao"), config.MODOS)
        config.gravar_configuracao({"MODO": "servidor"})
        self.assertEqual(config.ler_configuracao()["MODO"], "servidor")

    def test_modulos_compartilhados_carregam(self):
        import politica_impressao  # noqa: F401
        import snmp_rede  # noqa: F401
        import servidor_nucleo  # noqa: F401
        import medidor_cor  # noqa: F401


if __name__ == "__main__":
    try:
        resultado = unittest.main(verbosity=2, exit=False).result
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    sys.exit(0 if resultado.wasSuccessful() else 1)
