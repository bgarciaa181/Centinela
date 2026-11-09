# Laboratorio

Red donde probamos Centinela. Está separada en tres zonas, como en una empresa.

## Esquema

```
        [ Kali - atacante ]
               |
     ======= Internet =======
               |
      [ Firewall OPNsense ]
         |              |
   ---- DMZ ----    ---- Gestión ----
   web Linux        servidor central
   web Windows      (panel y alertas)
```

## Direcciones

| Red | Tipo en VirtualBox | Rango | Equipos |
|---|---|---|---|
| Internet | Red NAT "inet" | 192.168.100.0/24 | Firewall .10, Kali .50 |
| DMZ | Red interna "dmz" | 10.10.10.0/24 | Firewall .1, web Linux .10, web Windows .20 |
| Gestión | Solo-anfitrión | 10.10.20.0/24 | Firewall .1, servidor central .10, PC anfitrión .2 |

## Reglas del firewall

| Desde | Hacia | Permitido |
|---|---|---|
| Internet | DMZ | Solo web (80 y 443) |
| DMZ | Gestión | Solo alertas, syslog y NTP |
| Gestión | DMZ | SSH y administración |
| DMZ | Internet | Nada (así una webshell no puede conectarse hacia fuera) |
| Lo demás | | Bloqueado |

## Máquinas

| Máquina | RAM | Estado |
|---|---|---|
| Firewall OPNsense | 1 GB | En curso |
| Web Linux (Ubuntu Server + Apache + DVWA) | 1 GB | Pendiente |
| Servidor central (Ubuntu Server) | 1-2 GB | Pendiente |
| Kali | 2 GB | Pendiente |
| Web Windows Server (IIS) | 2-4 GB | Pendiente |

## Fase 1: redes y firewall

1. VirtualBox > Archivo > Herramientas > Administrador de red
   - Redes NAT > Crear: nombre "inet", prefijo "192.168.100.0/24", sin DHCP
   - Redes solo-anfitrión > Crear: IP "10.10.20.2", máscara "255.255.255.0", sin DHCP
2. VM nueva para OPNsense: tipo BSD, FreeBSD 64-bit, 1 GB RAM, 20 GB disco
   - Adaptador 1: Red NAT "inet" (WAN)
   - Adaptador 2: Red interna "dmz" (OPT1)
   - Adaptador 3: Solo-anfitrión (LAN)
3. Instalar con usuario "installer" / "opnsense"
4. Después entrar con "root" / "opnsense":
   - Opción 1: WAN = em0, LAN = em2, OPT1 = em1
   - Opción 2: WAN "192.168.100.10/24" con puerta de enlace "192.168.100.1", LAN "10.10.20.1/24"
5. Comprobar: entrar desde el navegador del PC a "https://10.10.20.1"

## Fases siguientes

Se irán añadiendo aquí según las vayamos haciendo.
