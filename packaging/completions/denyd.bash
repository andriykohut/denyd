# bash completion for denyd(8). It never runs denyd, so it works the same for
# every user. Rule names and bans are left out, because only root can read them.

_denyd() {
	local cur=${COMP_WORDS[COMP_CWORD]} flag='' args=0 i
	COMPREPLY=()

	# bash passes a redirection to this function as ordinary words.
	if [[ ${COMP_WORDS[COMP_CWORD - 1]} == *[\<\>]* ]]; then
		compopt -o default
		return
	fi
	if ((COMP_CWORD == 1)); then
		mapfile -t COMPREPLY < <(compgen -W 'run validate ban unban bans why test help' -- "$cur")
		return
	fi
	case ${COMP_WORDS[1]} in
	run | validate | test) flag=-config ;;
	ban) flag=-for ;;
	*) return ;;
	esac

	if [[ ${COMP_WORDS[COMP_CWORD - 1]} == "$flag" ]]; then
		[[ $flag == -config ]] && compopt -o default
		return
	fi
	for ((i = 2; i < COMP_CWORD; i++)); do
		if [[ ${COMP_WORDS[i]} == "$flag" ]]; then ((i++)); else ((++args)); fi
	done

	if [[ $cur == -* ]]; then
		mapfile -t COMPREPLY < <(compgen -W "$flag" -- "$cur")
	fi
	if [[ ${COMP_WORDS[1]} == test ]] && ((args == 1)); then
		case $cur in
		'')
			mapfile -t COMPREPLY < <(compgen -f)
			COMPREPLY+=(-)
			compopt -o filenames
			;;
		-) COMPREPLY+=(-) ;;
		# readline completes a partly typed name itself, with its quoting and ~.
		*) compopt -o default ;;
		esac
	fi
}

complete -F _denyd denyd
