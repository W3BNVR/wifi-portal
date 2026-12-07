# NetMap – netwerkkaart voor Omada

NetMap is onderdeel van de wifi-portal: hij draait in dezelfde container als interne dienst (de portal start
hem zelf en herstart hem als hij stopt) en staat in de zijbalk onder **NetMap**. Hij gebruikt dezelfde
Omada-gegevens als de portal (`OMADA_URL`, `OMADA_CLIENT_ID`, `OMADA_CLIENT_SECRET`); alles wat anders moet
(andere Omada-app, Homey, MQTT, Docker) stel je in bij **NetMap → Koppelingen**. Gegevens staan in
`/data/netmap` (settings.json, history.json, snapshots/).

NetMap brengt het Omada-netwerk één keer per week (of op de knop **Nu synchroniseren**) in kaart brengt. Het resultaat is een interactieve webpagina:

- **een vlak per locatie** (Omada-site) met één **boom**: internet (wolk) → gateway → switch (met poortvakjes) → AP/apparaat → client
- **elk bedraad apparaat heeft een eigen rechte lijn** vanaf zijn eigen poort; lijnen kruisen of overlappen elkaar niet. **Alleen wifi** gebruikt schuine stippellijnen vanaf de EAP.
- **alle clients los**, in de **kleur van hun VLAN**. VLANs zet je aan of uit met de knoppen bovenaan, dan schuift de boom in elkaar.
- **VPN's over internet**: client-to-site VPN-servers (bv. WireGuard), site-to-site tunnels en externe locaties hangen aan de internetwolk.
- **SD-WAN**: Omada SD-WAN-groepen en site-to-site VPN's (IPsec/WireGuard) als tunnels tussen gateways. Locaties die niet in Omada staan kun je als "externe locatie" toevoegen; die worden met ping gecontroleerd.
- **momentopnames**: elke scan wordt bewaard (standaard 52 stuks). Per scan zie je wat er nieuw, verdwenen of verplaatst is (andere poort, AP, VLAN, IP of naam).
- details per apparaat (poortoverzicht met wie erop zit), zoeken, VLAN-filters, export als PNG.

## Docker, IoT en MQTT
- **Docker**: alle containers per Docker-netwerk, gepubliceerde poorten, health, verwijzingen in de config en **live verbindingen** (een paar metingen per scan via /proc): container→container in het paneel, container↔apparaat zichtbaar zodra je een container (of apparaat) aanklikt. Toegang via een alleen-lezen socket-proxy (alleen containers/netwerken, geen POST/exec).
- **Zigbee (Homey)**: elk apparaat met router/eindapparaat, de route vanaf de coördinator en het aantal **hops**.
- **Thread / Matter (Homey)**: de mesh met linkkwaliteit (lijndikte), hops vanaf de border router, slapende apparaten en Matter via wifi.
- **MQTT**: de broker op Homey; met een eigen alleen-lezen MQTT-account (in te stellen bij Koppelingen) ook alle bronnen/topics en welk apparaat of welke container erachter zit.

## Lagen (aan/uit bovenaan)
- **ACL's**: matrix 'van VLAN → naar VLAN' (toegestaan / geblokkeerd / alleen antwoordverkeer) met regelnummers, uitzonderingen als pijlen tussen apparaten, en per apparaat 'Mag X naar …?' met protocol en poort. Bron: Omada (gateway-, switch- en EAP-ACL's, IP-groepen) naast `acl.json` van de wifi-portal.
- **Blootstelling**: port forwards (met bron-beperking), VPN-servers, WAN-in-regels, UPnP en Cloudflare-tunnels; lijnen van de internetwolk naar het doel.
- **Gezondheid**: poortsnelheid (kleur), PoE per poort en budget, verkeer (lijndikte), kanaalbezetting per EAP en wifi-signaal per client.
- **IP-beheer**: bezetting per subnet, vaste DHCP-reserveringen, IP-conflicten en apparaten in een ander VLAN dan hun naam doet vermoeden.

Het tabblad **Bevindingen** vat samen wat opvalt: regels met verouderde IP's, verschillen tussen wifi-portal en Omada, live verkeer dat volgens de regels niet zou mogen, open poorten naar internet, trage uplinks, volle kanalen en meer.

## Gegevensbronnen (alleen lezen)
Omada Open API (client credentials): `sites`, `vpn/client-to-site-vpn-servers`, `devices`, `v2 topology`, `devices/uplink-info`, `lan-networks`, `clients`, `insight/clients` (offline), `switches` (+ `switches/es` voor Agile/ES), `lldp-neighbors`, `gateways`, `sdwan/sdwan-group`, `vpn/site-to-site-vpns`, `vpn/wireguard-peers`, `setting/vpn/stats/s2s`.
Optioneel worden de namen uit de wifi-portal database gebruikt (alleen lezen). Sleutels en wachtwoorden die de API teruggeeft (bv. WireGuard private keys) worden **nooit** opgeslagen.

> SD-WAN-groepen zijn alleen leesbaar als de Open API-app in Omada de rol *Administrator* heeft met toegang tot alle sites. Zonder die rechten meldt netmap dat onder **Meldingen**.

## Installatie
Niets extra's: NetMap zit in het image `ghcr.io/w3bnvr/wifi-portal`. Bij de eerste start draait er meteen een scan.

Optioneel, voor Docker op de kaart: een alleen-lezen socket-proxy naast de portal en `/proc` van de host
alleen-lezen in de portal-container, bv. in je compose:
```yaml
  wifi-portal:
    volumes:
      - /proc:/host/proc:ro
  docker-proxy:
    image: tecnativa/docker-socket-proxy:latest
    environment: { CONTAINERS: 1, NETWORKS: 1, POST: 0 }
    volumes: [ "/var/run/docker.sock:/var/run/docker.sock:ro" ]
```
en dan bij **Koppelingen → Docker**: `http://docker-proxy:2375`, het IP en de naam van de host en `/host/proc`.

Wil je toch een losse NetMap-container gebruiken, zet dan `NETMAP_URL` in de portal; de interne dienst start dan niet.

## Instellingen (NetMap → Kaartinstellingen)
- Dag en tijd van de wekelijkse scan
- `remote_sites`: externe locaties, bv.
  `{"name": "Tweede huis", "label": "SD-WAN", "via": "ToTweedeHuis", "subnets": ["10.10.0.0/24"], "hosts": [{"name": "NAS2", "ip": "10.10.0.2"}]}`
- `uplinks`: een verkeerde uplink corrigeren (handig als LLDP de topologie in de war brengt)
- `names` / `hide`: eigen namen of verborgen MAC-adressen

## Ontwikkelen
`python tools/mock_scan.py /tmp/demo` maakt twee demo-scans met nagebootste API-antwoorden. Start daarna met
`NETMAP_DATA=/tmp/demo NETMAP_NO_SCHEDULER=1 flask --app app/main run` (vanuit `portal/netmap/`).
