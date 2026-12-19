#!/usr/bin/env python3
"""
watson_lab.py - Ayudante de laboratorio para W4T$0N / Jesus

Pensado SOLO para laboratorios autorizados (Hack The Box, Hack4u,
maquinas virtuales propias). No ataca nada: organiza tus notas y
resume la salida de nmap que tu ya hayas generado.

Uso:
  python3 watson_lab.py init <nombre-maquina>
      Crea la carpeta de la maquina con notas y checklist.

  python3 watson_lab.py parse-nmap <escaneo.xml> [--out resumen.md]
      Lee un XML de nmap (-oX) y genera un resumen en Markdown
      con puertos abiertos y siguientes comprobaciones sugeridas.

Ejemplo completo:
  python3 watson_lab.py init maquina-htb
  nmap -sC -sV -oX maquina-htb/scans/inicial.xml <IP-del-lab>
  python3 watson_lab.py parse-nmap maquina-htb/scans/inicial.xml
"""

import argparse
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

# Siguientes pasos genericos por servicio, para estudiar en el lab.
NEXT_STEPS = {
    "http": "Revisar titulo, cabeceras, robots.txt y rutas comunes; anotar tecnologia y version.",
    "https": "Igual que http, y revisar el certificado (nombres alternativos pueden dar pistas).",
    "ssh": "Anotar version; probar solo credenciales que el laboratorio te haya dado.",
    "ftp": "Comprobar si el lab permite acceso anonimo y listar ficheros visibles.",
    "smb": "Listar recursos compartidos visibles en el lab y anotar permisos.",
    "microsoft-ds": "Listar recursos compartidos visibles en el lab y anotar permisos.",
    "dns": "Anotar registros; en labs propios puede haber transferencia de zona permitida.",
    "mysql": "Anotar version; conectar solo con credenciales del laboratorio.",
    "postgresql": "Anotar version; conectar solo con credenciales del laboratorio.",
    "rdp": "Anotar version del servicio; acceso solo con credenciales del laboratorio.",
    "telnet": "Servicio inseguro: anotarlo como hallazgo en tus notas.",
    "smtp": "Anotar banner y comprobar que usuarios acepta el lab (VRFY/EXPN si esta permitido).",
    "pop3": "Anotar banner y version.",
    "imap": "Anotar banner y version.",
    "snmp": "En labs propios, revisar comunidad por defecto y que informacion expone.",
    "ldap": "Anotar dominio/base DN que expone el servicio.",
    "kerberos": "Anotar realm/dominio; tipico en labs de Active Directory.",
}

NOTES_TEMPLATE = """# {name}

- Plataforma: (Hack The Box / Hack4u / VM propia)
- IP del lab:
- Fecha de inicio:
- Objetivo:

## Enumeracion
- [ ] Escaneo inicial guardado en scans/
- [ ] Puertos y servicios anotados
- [ ] Versiones revisadas

## Hallazgos
<!-- Que has encontrado y como lo has comprobado -->

## Credenciales del lab
<!-- Solo las que te de el propio laboratorio -->

## Camino hasta la flag / objetivo
<!-- Paso a paso, para poder escribir el writeup despues -->

## Lecciones aprendidas
<!-- Que tecnica nueva has aprendido en esta maquina -->
"""


def cmd_init(name: str) -> int:
    base = Path(name)
    if base.exists() and any(base.iterdir()):
        print(f"[!] '{name}' ya existe y no esta vacia. No toco nada.")
        return 1
    for sub in ("scans", "loot", "scripts"):
        (base / sub).mkdir(parents=True, exist_ok=True)
    notes = base / "notas.md"
    if not notes.exists():
        notes.write_text(NOTES_TEMPLATE.format(name=name), encoding="utf-8")
    print(f"[+] Laboratorio '{name}' creado:")
    print(f"    {name}/notas.md   -> tu checklist y writeup")
    print(f"    {name}/scans/     -> salidas de nmap y demas")
    print(f"    {name}/loot/      -> ficheros que descargues del lab")
    print(f"    {name}/scripts/   -> scripts que montemos juntos")
    return 0


def parse_nmap_xml(path: Path):
    tree = ET.parse(path)
    root = tree.getroot()
    hosts = []
    for host in root.findall("host"):
        addr_el = host.find("address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = host.find("address")
        address = addr_el.get("addr", "?") if addr_el is not None else "?"
        hostname = ""
        hn = host.find("hostnames/hostname")
        if hn is not None:
            hostname = hn.get("name", "")
        ports = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            ports.append(
                {
                    "port": port.get("portid", "?"),
                    "proto": port.get("protocol", "tcp"),
                    "service": service.get("name", "") if service is not None else "",
                    "product": service.get("product", "") if service is not None else "",
                    "version": service.get("version", "") if service is not None else "",
                    "extra": service.get("extrainfo", "") if service is not None else "",
                }
            )
        hosts.append({"address": address, "hostname": hostname, "ports": ports})
    return hosts


def render_summary(hosts) -> str:
    lines = ["# Resumen del escaneo", ""]
    if not hosts:
        lines.append("No se encontraron hosts en el XML.")
        return "\n".join(lines) + "\n"
    for host in hosts:
        title = host["address"]
        if host["hostname"]:
            title += f" ({host['hostname']})"
        lines += [f"## {title}", ""]
        if not host["ports"]:
            lines += ["Sin puertos abiertos en este escaneo.", ""]
            continue
        lines += [
            "| Puerto | Servicio | Version |",
            "|---|---|---|",
        ]
        for p in host["ports"]:
            version = " ".join(x for x in (p["product"], p["version"], p["extra"]) if x)
            lines.append(f"| {p['port']}/{p['proto']} | {p['service']} | {version} |")
        lines += ["", "### Siguientes comprobaciones sugeridas", ""]
        seen = set()
        for p in host["ports"]:
            step = NEXT_STEPS.get(p["service"])
            if step and p["service"] not in seen:
                seen.add(p["service"])
                lines.append(f"- **{p['port']}/{p['proto']} {p['service']}**: {step}")
        if not seen:
            lines.append("- Anotar versiones y buscar en la documentacion del lab.")
        lines.append("")
    return "\n".join(lines)


def cmd_parse_nmap(xml_file: str, out: str | None) -> int:
    path = Path(xml_file)
    if not path.is_file():
        print(f"[!] No encuentro el fichero: {xml_file}")
        return 1
    try:
        hosts = parse_nmap_xml(path)
    except ET.ParseError as exc:
        print(f"[!] El XML no se pudo leer: {exc}")
        return 1
    summary = render_summary(hosts)
    out_path = Path(out) if out else path.with_suffix(".resumen.md")
    out_path.write_text(summary, encoding="utf-8")
    total_ports = sum(len(h["ports"]) for h in hosts)
    print(summary)
    print(f"[+] Resumen guardado en {out_path} ({total_ports} puertos abiertos)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Ayudante de laboratorio autorizado (HTB / Hack4u / VM propia)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Crea la carpeta de una maquina del lab")
    p_init.add_argument("name", help="Nombre de la maquina")

    p_parse = sub.add_parser("parse-nmap", help="Resume un XML de nmap en Markdown")
    p_parse.add_argument("xml", help="Ruta al XML generado con nmap -oX")
    p_parse.add_argument("--out", help="Ruta del resumen (por defecto, junto al XML)")

    args = parser.parse_args()
    if args.command == "init":
        return cmd_init(args.name)
    if args.command == "parse-nmap":
        return cmd_parse_nmap(args.xml, args.out)
    return 2


if __name__ == "__main__":
    sys.exit(main())
