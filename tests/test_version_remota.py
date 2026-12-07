"""Tests de la consulta de la version publicada en la rama de GitHub."""

import urllib.error
from datetime import datetime, timedelta

import pytest

import version_remota
from version import VERSION
from version_remota import ConsultorVersionRemota, ErrorVersionRemota

CHANGELOG = """# Changelog

## [Unreleased]

- sin publicar

## [99.1.0] - 2026-12-01

### Anadido

- **Menu** nuevo

## [99.0.0] - 2026-11-01

- otra cosa

## [1.0.0] - 2020-01-01

- vieja
"""


class Reloj:
    """Momento actual controlable desde el test."""

    def __init__(self):
        self.momento = datetime(2026, 12, 7, 12, 0, 0)

    def __call__(self):
        return self.momento

    def avanzar(self, segundos):
        self.momento += timedelta(seconds=segundos)


class GithubFalso:
    """Descarga simulada: sirve version.py y CHANGELOG.md y cuenta las peticiones."""

    def __init__(self, version="99.1.0", changelog=CHANGELOG, error=None):
        self.version = version
        self.changelog = changelog
        self.error = error
        self.urls = []

    def __call__(self, url, maximoBytes):
        self.urls.append(url)
        if self.error:
            raise self.error
        if "/contents/version.py" in url:
            return f'"""doc"""\n\nVERSION = "{self.version}"\n'
        return self.changelog


@pytest.fixture
def reloj():
    return Reloj()


def crear(tmp_path, github, reloj):
    return ConsultorVersionRemota(descargar=github, rutaCache=tmp_path / "cache.json", ahora=reloj)


def test_extraerVersion():
    assert version_remota.extraerVersion('VERSION = "1.6.0"\n') == "1.6.0"
    assert version_remota.extraerVersion("nada") is None
    assert version_remota.extraerVersion(None) is None


def test_extraerNovedades_soloLasPosterioresALaInstalada():
    novedades = version_remota.extraerNovedades(CHANGELOG, "1.0.0")

    assert [n["version"] for n in novedades] == ["99.1.0", "99.0.0"]
    assert novedades[0]["fecha"] == "2026-12-01"
    assert "**Menu** nuevo" in novedades[0]["texto"]
    assert "sin publicar" not in novedades[0]["texto"]


def test_extraerNovedades_descartaLaUltimaSeccionCortada():
    # sin cabecera detras no se sabe si la seccion esta entera
    texto = "## [2.0.0] - 2026-01-01\n- a medias"

    assert version_remota.extraerNovedades(texto, "1.0.0") == []


def test_extraerNovedades_alDia():
    assert version_remota.extraerNovedades(CHANGELOG, "99.1.0") == []


@pytest.mark.parametrize("repositorio,rama", [("a/b/c", "main"), ("../x", "main"), ("a/b", "ma in"), ("a/b", "../main")])
def test_construirUrl_rechazaValoresRaros(repositorio, rama):
    with pytest.raises(ErrorVersionRemota):
        version_remota.construirUrl("version.py", repositorio, rama)


def test_construirUrl_codificaLaRama():
    url = version_remota.construirUrl("version.py", "dueno/repo", "feature/x")

    assert url == "https://api.github.com/repos/dueno/repo/contents/version.py?ref=feature%2Fx"


def test_consultar_versionNuevaTraeNovedades(tmp_path, reloj):
    github = GithubFalso()

    resultado = crear(tmp_path, github, reloj).consultar()

    assert resultado["publicada"] == "99.1.0"
    assert resultado["error"] is None
    assert [n["version"] for n in resultado["novedades"]] == ["99.1.0", "99.0.0"]
    assert resultado["instalada"] == VERSION


def test_consultar_alDiaNoDescargaElChangelog(tmp_path, reloj):
    github = GithubFalso(version=VERSION)

    resultado = crear(tmp_path, github, reloj).consultar()

    assert resultado["novedades"] == []
    assert len(github.urls) == 1


def test_consultar_usaLaCacheYCaducaConElTiempo(tmp_path, reloj, monkeypatch):
    monkeypatch.setattr(version_remota.Config, "actualizacionesCacheSegundos", 3600)
    github = GithubFalso(version=VERSION)
    consultor = crear(tmp_path, github, reloj)

    consultor.consultar()
    reloj.avanzar(3500)
    consultor.consultar()
    assert len(github.urls) == 1

    reloj.avanzar(200)
    consultor.consultar()
    assert len(github.urls) == 2


def test_consultar_forzadoSaltaLaCachePeroNoSeguido(tmp_path, reloj):
    github = GithubFalso(version=VERSION)
    consultor = crear(tmp_path, github, reloj)

    consultor.consultar()
    consultor.consultar(forzar=True)
    assert len(github.urls) == 1  # menos de ESPERA_MINIMA_FORZADO_SEGUNDOS

    reloj.avanzar(version_remota.ESPERA_MINIMA_FORZADO_SEGUNDOS + 1)
    consultor.consultar(forzar=True)
    assert len(github.urls) == 2


def test_consultar_cacheDeOtraVersionInstaladaNoVale(tmp_path, reloj):
    github = GithubFalso(version=VERSION)
    consultor = crear(tmp_path, github, reloj)
    consultor.consultar()

    datos = (tmp_path / "cache.json").read_text(encoding="utf-8").replace(f'"instalada": "{VERSION}"', '"instalada": "0.0.1"')
    (tmp_path / "cache.json").write_text(datos, encoding="utf-8")
    consultor.consultar()

    assert len(github.urls) == 2


@pytest.mark.parametrize(
    "codigo,fragmento",
    [(404, "no encuentra el repositorio"), (403, "limita las consultas"), (500, "respondio 500")],
)
def test_consultar_erroresHttp(tmp_path, reloj, codigo, fragmento):
    github = GithubFalso(error=urllib.error.HTTPError("url", codigo, "x", {}, None))

    resultado = crear(tmp_path, github, reloj).consultar()

    assert resultado["publicada"] is None
    assert fragmento in resultado["error"]


def test_consultar_falloConservaLaUltimaVersionConocida(tmp_path, reloj):
    github = GithubFalso()
    consultor = crear(tmp_path, github, reloj)
    consultor.consultar()

    github.error = TimeoutError("timed out")
    reloj.avanzar(version_remota.ESPERA_MINIMA_FORZADO_SEGUNDOS + 1)
    resultado = consultor.consultar(forzar=True)

    assert resultado["publicada"] == "99.1.0"
    assert resultado["novedades"]
    assert "No se pudo conectar" in resultado["error"]


def test_consultar_unFalloSeRecuerdaPocoTiempo(tmp_path, reloj):
    github = GithubFalso(error=TimeoutError("timed out"))
    consultor = crear(tmp_path, github, reloj)

    consultor.consultar()
    reloj.avanzar(version_remota.ESPERA_TRAS_FALLO_SEGUNDOS - 10)
    consultor.consultar()
    assert len(github.urls) == 1

    reloj.avanzar(20)
    consultor.consultar()
    assert len(github.urls) == 2


def test_consultar_versionPySinVersion(tmp_path, reloj):
    class SinVersion(GithubFalso):
        def __call__(self, url, maximoBytes):
            return "nada que ver"

    resultado = crear(tmp_path, SinVersion(), reloj).consultar()

    assert resultado["publicada"] is None
    assert "no declara" in resultado["error"]


def test_consultar_fallaElChangelogPeroHayVersion(tmp_path, reloj):
    class SoloVersion(GithubFalso):
        def __call__(self, url, maximoBytes):
            if "CHANGELOG" in url:
                raise urllib.error.URLError("caido")
            return super().__call__(url, maximoBytes)

    resultado = crear(tmp_path, SoloVersion(), reloj).consultar()

    assert resultado["publicada"] == "99.1.0"
    assert resultado["novedades"] == []
    assert resultado["error"] is None
