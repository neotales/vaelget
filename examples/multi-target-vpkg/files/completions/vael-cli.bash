_vael_cli() {
  COMPREPLY=($(compgen -W "--help --version status run" -- "${COMP_WORDS[COMP_CWORD]}"))
}
complete -F _vael_cli vael-cli
