"""Names and jobs used by seed.py. Invented data: public-domain or open titles."""

TEXTS = {
    "fr": {
        "admin_email": "admin@exemple.test", "admin_name": "Camille Exemple",
        # name, e-mail, active, e-mail verified, local space, expires in (days)
        "users": [("Dominique Martin", "dominique@exemple.test", True, True, True, 90),
                  ("Noa Petit", "noa@exemple.test", True, False, False, None),
                  ("Sam Bernard", "sam@exemple.test", False, True, False, None)],
        "provider_main": "Mon Real-Debrid", "provider_backup": "AllDebrid de secours",
        "nas": "NAS du salon", "local": "Stockage du serveur", "folder": "Films",
        # title, text, severity, type, banner and acknowledgement
        "announcements": [
            ("Maintenance du NAS samedi de 8 h à 9 h",
             "Les envois vers le NAS seront suspendus pendant l’intervention.", "warning", "maintenance", True),
            ("La recherche Prowlarr est disponible",
             "Ouvrez Prowlarr dans le menu pour chercher et ajouter un résultat.", "info", "news", False)],
        "api_keys": [("Prowlarr", ["qbittorrent:write"]), ("Script d’ajout", ["qbittorrent:write"])],
        "gotify": "Gotify maison", "webhook": "Webhook domotique",
        "rule_errors": "Échecs", "rule_done": "Jobs terminés",
        "oidc": "Annuaire de l’association", "oidc_button": "Continuer avec l’annuaire",
    },
    "en": {
        "admin_email": "admin@example.test", "admin_name": "Alex Example",
        "users": [("Robin Martin", "robin@example.test", True, True, True, 90),
                  ("Noa Small", "noa@example.test", True, False, False, None),
                  ("Sam Taylor", "sam@example.test", False, True, False, None)],
        "provider_main": "My Real-Debrid", "provider_backup": "Backup AllDebrid",
        "nas": "Living-room NAS", "local": "Server storage", "folder": "Movies",
        "announcements": [
            ("NAS maintenance on Saturday, 8 to 9 am",
             "Transfers to the NAS are paused during the work.", "warning", "maintenance", True),
            ("Prowlarr search is available",
             "Open Prowlarr from the menu to search and add a result.", "info", "news", False)],
        "api_keys": [("Prowlarr", ["qbittorrent:write"]), ("Upload script", ["qbittorrent:write"])],
        "gotify": "Home Gotify", "webhook": "Home automation webhook",
        "rule_errors": "Failures", "rule_done": "Finished jobs",
        "oidc": "Association directory", "oidc_button": "Continue with the directory",
    },
}

_SENT = {"sent_to_destination": 1, "destination_status": "completed", "destination_progress": 100}

# Newest first. "to" is the destination, none meaning links only.
JOBS = [
    {"name": "debian-13.2.0-amd64-netinst.iso", "status": "completed", "source": "magnet", "gb": 0.8,
     "to": "local", "extra": _SENT},
    {"name": "ubuntu-26.04-desktop-amd64.iso", "status": "downloading", "source": "torrent_file", "gb": 6.1,
     "to": "local", "progress": 42},
    {"name": "Sintel.2010.2160p", "status": "ready", "source": "magnet", "gb": 5.4, "to": "local",
     "extra": {"destination_status": "downloading", "destination_progress": 37}},
    {"name": "Blender.Open.Movies.Collection", "status": "ready", "source": "magnet", "gb": 12.6, "files": 4},
    {"name": "Tears.of.Steel.2012.1080p", "status": "failed", "source": "magnet", "gb": 1.9},
    {"name": "Elephants.Dream.2006.1080p", "status": "ready", "source": "magnet", "gb": 1.1, "to": "nas",
     "extra": {"destination_status": "failed",
               "destination_message": "Destination connection error. Please check the URL and network access."}},
    {"name": "Fedora-Workstation-43-x86_64.iso", "status": "created", "source": "torrent_file", "gb": 2.3},
    {"name": "Cosmos.Laundromat.2015.2160p", "status": "completed", "source": "direct_link", "gb": 4.2,
     "to": "nas", "extra": _SENT, "backup": True},
    {"name": "Big.Buck.Bunny.2008.1080p", "status": "ready", "source": "magnet", "gb": 0.7, "backup": True},
    {"name": "archlinux-2026.12.01-x86_64.iso", "status": "cancelled", "source": "magnet", "gb": 1.2},
    {"name": "LibriVox.Les.Miserables.FLAC", "status": "downloading", "source": "magnet", "gb": 1.4,
     "files": 3, "progress": 71},
    {"name": "Spring.2019.4K", "status": "completed", "source": "magnet", "gb": 3.3, "to": "local",
     "extra": _SENT},
]
