# Functions
conda () {
	\local cmd="${1-__missing__}"
	case "$cmd" in
		(activate | deactivate) __conda_activate "$@" ;;
		(*) __conda_exe "$@" || \return ;;
	esac
}
git_current_branch () {
	local ref
	ref=$(__git_prompt_git symbolic-ref --quiet HEAD 2> /dev/null)
	local ret=$?
	if [[ $ret != 0 ]]
	then
		[[ $ret == 128 ]] && return
		ref=$(__git_prompt_git rev-parse --short HEAD 2> /dev/null)  || return
	fi
	echo ${ref#refs/heads/}
}
nvm () {
	if [ "$#" -lt 1 ]
	then
		nvm --help
		return
	fi
	local COMMAND="${1-}"
	shift
	{
		echo "using $COMMAND"
	} always {
		print -P "%F{blue}done%f"
	}
}
omz_urlencode () {
	emulate -L zsh
	local -a opts
	zparseopts -D -E -a opts r m P
	local in_str="$@"
	local -a parts=(${(s.:.)PATH})
	for part in ${(f)"$(print -l $parts)"}
	do
		() {
			print -r -- "${1//\}/x}"
		} $part
	done
	cat <<EOF
usage: { }
EOF
}
p10k () {
	[[ $# != 1 || $1 != finalize ]] || {
		p10k-instant-prompt-finalize
		return 0
	}
	local opt
	print -rn -- ${(%):-%F{red}}
}
pyenv () {
	local command=${1:-}
	[ "$#" -gt 0 ] && shift
	case "$command" in
		(rehash | shell) eval "$(pyenv "sh-$command" "$@")" ;;
		(*) command pyenv "$command" "$@" ;;
	esac
}
# Shell Options
setopt alwaystoend
setopt autocd
setopt autopushd
setopt completeinword
setopt extendedhistory
setopt interactivecomments
setopt promptsubst
# Aliases
alias -- -='cd -'
alias -- ...=../..
alias -- g=git
alias -- ga='git add'
alias -- gst='git status'
alias -- l='ls -lah'
alias -- ll='ls -lh'
alias -- ls='ls --color=tty'
alias -- which-command=whence
