# A realistic ~/.bashrc as a login shell reads it (no interactive guard): the
# inits of common tools (nvm, conda, pyenv, direnv, starship) as they define
# functions, aliases with quotes, an exported function, a here-document.
HISTCONTROL=ignoreboth
shopt -s histappend
alias ls='ls --color=auto'
alias grep='grep --color=auto'
alias ll='ls -alF'
alias la='ls -A'
alias ..="cd .."
alias gs="git status -sb"
alias alert='notify-send --urgency=low -i "$([ $? = 0 ] && echo terminal || echo error)" "$(history|tail -n1|sed -e '\''s/^\s*[0-9]\+\s*//;s/[;&|]\s*alert$//'\'')"'
export NVM_DIR="$HOME/.nvm"
nvm_echo() { command printf %s\\n "$*" 2>/dev/null; }
nvm_has() { type "${1-}" >/dev/null 2>&1; }
nvm_ls_remote() {
  local PATTERN="${1-}"
  local VERSIONS
  VERSIONS="$(nvm_ls_remote_index_tab node std "${PATTERN}" | while read -r line; do echo "${line%%[[:space:]]*}"; done)"
  case "${PATTERN}" in
    lts/*) nvm_echo "lts" ;;
    *) nvm_echo "${VERSIONS}" ;;
  esac
  cat <<EOF
usage: nvm ls-remote [pattern] { }
EOF
  cat <<-'EOT'
	tabbed } body
	EOT
}
nvm() {
  if [ "$#" -lt 1 ]; then nvm --help; return; fi
  local COMMAND="${1-}"; shift
  case $COMMAND in
    use) echo "using $1" ;;
    *) >&2 echo "unknown"; return 127 ;;
  esac
}
__conda_exe() ( "$CONDA_EXE" $_CE_M $_CE_CONDA "$@" )
__conda_hashr() {
    if [ -n "${ZSH_VERSION:+x}" ]; then
        \rehash
    else
        \hash -r
    fi
}
__conda_activate() {
    \local ask_conda
    ask_conda="$(PS1="${PS1:-}" __conda_exe shell.posix "$@")" || \return
    \eval "$ask_conda"
    __conda_hashr
}
conda() {
    \local cmd="${1-__missing__}"
    case "$cmd" in
        activate|deactivate) __conda_activate "$@" ;;
        *) __conda_exe "$@" || \return ;;
    esac
}
_direnv_hook() {
  local previous_exit_status=$?;
  trap -- '' SIGINT;
  eval "$(direnv export bash)";
  trap - SIGINT;
  return $previous_exit_status;
};
pyenv() {
  local command
  command="${1:-}"
  if [ "$#" -gt 0 ]; then shift; fi
  case "$command" in
  rehash|shell) eval "$(pyenv "sh-$command" "$@")";;
  *) command pyenv "$command" "$@";;
  esac
}
mkcd() { mkdir -p -- "$1" && cd -P -- "$1"; }
extract() {
  for f in "$@"; do
    case "$f" in
      *.tar.gz|*.tgz) tar xzf "$f" ;;
      *) echo "'$f' cannot be extracted" ;;
    esac
  done
}
myfn_exported() { echo exported; }
export -f myfn_exported
starship_precmd() { STARSHIP_CMD_STATUS=$? STARSHIP_PIPE_STATUS=(${PIPESTATUS[@]}); local x=$(( 1 + 2 )); }
PROMPT_COMMAND="starship_precmd;${PROMPT_COMMAND}"
# Constructs real inits use (git-prompt.sh, git-completion.bash): a case pattern `{)`,
# a parameter expansion with a blank and a brace, a here-document after `done`.
aliased_word() {
  for word in $1; do
    case "$word" in
      \(\)) : parens ;;
      {) : skip start of shell helper function ;;
      *) cur="${word%;}"; break ;;
    esac
  done
}
show_upstream() {
  local svn_upstream="a: b"
  svn_upstream=${svn_upstream#*: }
  local d=${UNSET:-{}}
  while read -r key value; do
    echo "$key"
  done <<-OUTPUT
$svn_upstream
OUTPUT
  echo "${d}"
}
