# bash completion for the terminals of the guest, and the size of a page that less does not stop at
export LESS="-FRX" SYSTEMD_PAGER=cat PAGER=less
[ -n "${BASH_VERSION-}" ] && [ -r /usr/share/bash-completion/bash_completion ] && . /usr/share/bash-completion/bash_completion
