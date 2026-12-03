# A realistic ~/.zshrc (oh-my-zsh style, self-contained: no network, no framework install).
# Stands for what Mac users have: a framework's lib functions and plugins, a prompt theme with
# precmd/preexec hooks, conda/nvm/pyenv init blocks, aliases (with quotes), global and suffix
# aliases, setopt, autoload, typeset -A, PATH through the path array.
export ZSH="$HOME/.oh-my-zsh"
typeset -U path PATH
path=("$HOME/.local/bin" "$HOME/bin" /usr/local/bin $path)
export EDITOR=vim
HISTFILE="$HOME/.zsh_history"
HISTSIZE=50000
SAVEHIST=10000
setopt extended_history hist_expire_dups_first hist_ignore_dups hist_ignore_space inc_append_history share_history
setopt auto_cd auto_pushd pushd_ignore_dups pushdminus interactive_comments long_list_jobs
setopt prompt_subst
unsetopt beep
autoload -Uz colors && colors
autoload -Uz add-zsh-hook
autoload -Uz is-at-least
typeset -A ZSH_HIGHLIGHT_STYLES
ZSH_HIGHLIGHT_STYLES[command]='fg=green'
typeset -gA __omz_git_cache

# lib/functions.zsh (oh-my-zsh)
function zsh_stats() {
  fc -l 1 | awk '{ CMD[$2]++; count++; } END { for (a in CMD) print CMD[a] " " CMD[a]*100/count "% " a }' | grep -v "./" | sort -nr | head -n 20 | column -c3 -s " " -t | nl
}
function take() {
  if [[ $1 =~ ^(https?|ftp).*\.(tar\.(gz|bz2|xz)|tgz)$ ]]; then
    local data="$(mktemp)"; curl -L "$1" > "$data"; tar xf "$data"; thedir="$(tar tf "$data" | head -n 1)"; rm "$data"
  else
    mkdir -p "$@" && cd "${@:$#}"
  fi
}
function omz_urlencode() {
  emulate -L zsh
  local -a opts
  zparseopts -D -E -a opts r m P
  local in_str="$@"
  local url_str=""
  local spaces_as_plus
  if [[ -z $opts[(r)-P] ]]; then spaces_as_plus=1; fi
  local str="$in_str"
  local i byte ord LC_ALL=C
  export LC_ALL
  local reserved=';/?:@&=+$,'
  for (( i = 1; i <= ${#str}; ++i )); do
    byte="$str[i]"
    if [[ "$byte" =~ "[a-zA-Z0-9]" ]]; then url_str+="$byte"
    elif [[ "$byte" == " " && -n $spaces_as_plus ]]; then url_str+="+"
    else ord=$(( [##16] #byte )); url_str+="%$ord"; fi
  done
  echo -E "$url_str"
}
# lib/git.zsh: a prompt helper with braces and parameter flags
function git_current_branch() {
  local ref
  ref=$(command git symbolic-ref --quiet HEAD 2>/dev/null)
  local ret=$?
  if [[ $ret != 0 ]]; then
    [[ $ret == 128 ]] && return
    ref=$(command git rev-parse --short HEAD 2>/dev/null) || return
  fi
  echo ${ref#refs/heads/}
}
function __git_prompt_git() { GIT_OPTIONAL_LOCKS=0 command git "$@" }
function git_prompt_info() {
  if ! __git_prompt_git rev-parse --git-dir &>/dev/null || [[ "$(__git_prompt_git config --get oh-my-zsh.hide-info 2>/dev/null)" == 1 ]]; then return 0; fi
  local ref
  ref=$(__git_prompt_git symbolic-ref --short HEAD 2>/dev/null) || ref=$(__git_prompt_git rev-parse --short HEAD 2>/dev/null) || return 0
  echo "${ZSH_THEME_GIT_PROMPT_PREFIX}${ref:gs/%/%%}${ZSH_THEME_GIT_PROMPT_SUFFIX}"
}
# A theme: precmd/preexec hooks
__theme_precmd() { print -Pn "\e]0;%n@%m: %~\a" }
__theme_preexec() { __cmd_start=$EPOCHREALTIME }
add-zsh-hook precmd __theme_precmd
add-zsh-hook preexec __theme_preexec
PROMPT='%{$fg[cyan]%}%c%{$reset_color%} $(git_prompt_info)%(?.%{$fg[green]%}.%{$fg[red]%})❯%{$reset_color%} '
# A function with a here-document, a case, nested braces and an anonymous function
function mkproj() {
  local name=${1:?name}
  mkdir -p $name/{src,tests}
  cat > $name/README.md <<EOT
# ${name}
{ not a brace block }
EOT
  case $2 in
    py) print -r -- "python" ;;
    (js|ts) print -r -- "node" ;;
    *) ;;
  esac
  () { local x=1; print $x } 
}
function extract() {
  setopt localoptions noautopushd
  (( $# == 0 )) && { print -u2 "usage: extract file"; return 1 }
  local f; for f in "$@"; do
    case "${f:l}" in
      (*.tar.gz|*.tgz) tar zxvf "$f" ;;
      (*.zip) unzip "$f" ;;
      (*) print -u2 "unknown: $f" ;;
    esac
  done
}
# Plugins: aliases (git, common), global and suffix aliases
alias g='git'
alias ga='git add'
alias gst='git status'
alias gco='git checkout'
alias glog="git log --oneline --decorate --graph"
alias ll='ls -lh'
alias la='ls -lAh'
alias l='ls -lah'
alias md='mkdir -p'
alias _='sudo '
alias -- -='cd -'
alias ...='../..'
alias grep='grep --color=auto --exclude-dir={.bzr,CVS,.git,.hg,.svn}'
alias say_it='echo "it'\''s fine"'
alias -g G='| grep'
alias -g L='| less'
alias -s md=less
# nvm (its init block defines functions)
export NVM_DIR="$HOME/.nvm"
nvm() { print "nvm stand-in: $*" }
nvm_find_nvmrc() { local dir=$PWD; while [[ $dir != / ]]; do [[ -f $dir/.nvmrc ]] && { print $dir/.nvmrc; return }; dir=${dir:h}; done }
# >>> conda initialize >>>
__conda_setup="$('/opt/conda/bin/conda' 'shell.zsh' 'hook' 2> /dev/null)"
if [ $? -eq 0 ]; then
  eval "$__conda_setup"
else
  conda() { print "conda stand-in: $*" }
  __conda_activate() { export CONDA_PROMPT_MODIFIER="(${1:-base}) " }
fi
unset __conda_setup
# <<< conda initialize <<<
# pyenv
pyenv() { local command=${1:-}; [[ "$#" -gt 0 ]] && shift; command pyenv "$command" "$@" }
# A completion function (single underscore): Claude Code leaves it out
_mytool() { _arguments '1: :(build test)' }
