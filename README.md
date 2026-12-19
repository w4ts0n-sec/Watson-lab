# Kit de laboratorio de W4T$0N

Un primer script para tus prácticas de ciberseguridad en laboratorios
autorizados (Hack The Box, Hack4u o tu propia máquina virtual).
No ataca nada: organiza tus notas y resume tus escaneos para que
no pierdas tiempo copiando puertos a mano.

## Uso

Crear la carpeta de una máquina nueva:

```bash
python3 watson_lab.py init nombre-de-la-maquina
```

Escanear en tu laboratorio y guardar el XML:

```bash
nmap -sC -sV -oX nombre-de-la-maquina/scans/inicial.xml <IP-del-lab>
```

Convertir ese escaneo en un resumen legible, con siguientes pasos:

```bash
python3 watson_lab.py parse-nmap nombre-de-la-maquina/scans/inicial.xml
```

Eso genera `inicial.resumen.md` junto al XML, con la tabla de puertos
abiertos, versiones y qué comprobar después en cada servicio.

## Cuando conectes tu ordenador por Tailscale

Podré ejecutar esto contigo en tu máquina de laboratorio, revisar la
salida y montar el siguiente script que necesite esa máquina concreta.
