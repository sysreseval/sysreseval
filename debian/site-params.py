# /etc/sysreseval/params.py: site parameters of SysResEval (the Debian package).
#
# Python syntax.  This file is executed by /usr/lib/sysreseval/SRE/params.py after its own
# parameters and before the values derived from them, so any parameter of that file may be set
# here under the same name; a parameter left unset keeps the default of the package layout.
# It is read by `sre` (as root, through sudo) and by the sysreseval GUI (as the student): keep it
# owned by root, mode 0644.  A syntax error stops every command.
#
# Defaults of the package layout (set a line only to change it):
#
# sre_pub_dir = "/var/lib/sre"                # projects, archives, exam.json, the labs (lab/)
# sre_user_public_dir = "/var/lib/sre/home"   # the directories shared with the machines (/shared)
# lab_dir = "/var/lib/sre/lab"                # the labs: lab/sre -> /usr/share/sysreseval/lab/sre, plus the site's
# authorized_src_dir = ["/var/lib/sre/lab", "/usr/share/sysreseval/lab", "/home"]   # where a lab file may be
# archive_dirs = ["/var/lib/sre/archives"]    # where the evaluation archives are written
#                                             # ("/var/lib/sre/archives@@@day": one subdirectory per day there;
#                                             # "@@@daystart": per day a project started; "@@@start": per running
#                                             # project; "@@@day@@@start", "@@@daystart@@@start": both)
# archive_dirs_by_host = {}                   # the hosts that differ, theirs in place of archive_dirs:
#                                             # {"pc12": ["/var/lib/sre/archives@@@day"]}
# admin_uids = []                             # users allowed to run the archive tools (cat, sheet, outline, watch...)
# admin_gids = [2000]                         # groups allowed to run them
# allow_privileged_machines = True
# check_project_owner = True                 # user mode: own projects and root's only (False: every project)
# execute_commands_on_host = "shell"          # "shell", "split" or False
# terminal_cmd_prefix = ["/usr/bin/mate-terminal", "--"]   # external terminal of the GUI (the choices are in params.py)
# terminal_title_opt = "--title"
# debug_mode = False
#
# The container engine: what runs the machines of the projects.
#
# container_engine = None                     # None: "podman" when the package sysreseval-podman is installed, else "kathara".
#                                             #   "podman": rootless Podman containers of the sre user (the package
#                                             #   sysreseval-podman); "kathara": Docker through Kathara
# container_engine_by_host = {}               # the hosts that differ, by host name: {"pc12": "podman"}
# container_engines_allowed = None            # the engines a host may run projects with: ("podman", "kathara"); None: its default engine alone
# container_engines_allowed_by_host = {}      # the hosts that differ: {"pc12": ("podman", "kathara")}
#
# Those four are read by two functions of params.py, given the name the host gives itself
# ("pc12.example.org"): container_engine_of_host(hostname) and container_engines_allowed_of_host(hostname)
# (None: the default engine alone).  Written again here, they decide, e.g. the room pc on Podman:
#
# def container_engine_of_host(hostname):
#     if re.fullmatch(r"pc\d+(\..*)?", hostname):
#         return "podman"
#     entry = _of_this_host(container_engine_by_host, hostname)   # else the parameters above
#     return container_engine if entry is None else entry[1]
# images_from_other_stores = False           # True: an image missing when a project starts is copied from the store of another engine of the host that has it, instead of downloaded
# images_never_copied_from = ()              # the engines whose store is never the source of such a copy: ("kathara-kvm",)
# images_kept_by_prune = ()                  # the images `sre preload-images --prune` never removes, as name patterns: ("prom/*", "registry.example.org/*")
# agent_preload_engines = ("podman", "kathara")   # the engines whose images the web agent preloads, those the host allows; one alone: "podman"; None: all those the host allows
# agent_preload_engines_by_host = {}          # the hosts that differ: {"pc12": ("podman", "kathara"), "pc13": None}
# podman_dir = "/var/lib/sre/podman"          # Podman engine: its configuration and its images (a local disk)
# podman_uid_ranges = 256                     # Podman engine: projects running at once, each in its own uid range
