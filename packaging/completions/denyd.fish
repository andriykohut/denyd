# fish completion for denyd(8). It never runs denyd, so it works the same for
# every user. Rule names and bans are left out, because only root can read them.

# Succeeds when the command before the cursor is $command, or is missing if
# $command is empty, and when given $count, that many arguments follow it.
# __fish_seen_subcommand_from would also take a rule named "ban" for the command.
function __denyd_at --argument-names command count
	set -l words (commandline -opc)
	test "$words[2]" = "$command"; or return
	test -n "$count"; or return 0

	set -e words[1..2]
	set -l args 0
	set -l flag
	for word in $words
		if test -n "$flag"
			set flag
		else if contains -- $word -config -for
			set flag $word
		else
			set args (math $args + 1)
		end
	end
	test $args -eq $count
end

complete -c denyd -f
complete -c denyd -n '__denyd_at ""' -a run -d 'run the daemon'
complete -c denyd -n '__denyd_at ""' -a validate -d 'check the config, then exit'
complete -c denyd -n '__denyd_at ""' -a ban -d 'ban an address'
complete -c denyd -n '__denyd_at ""' -a unban -d 'lift a ban'
complete -c denyd -n '__denyd_at ""' -a bans -d 'list the bans in force'
complete -c denyd -n '__denyd_at ""' -a why -d 'say whether an address is blocked, and why'
complete -c denyd -n '__denyd_at ""' -a test -d 'show what a rule matches in a log'
complete -c denyd -n '__denyd_at ""' -a help -d 'print the usage'
complete -c denyd -n '__denyd_at run; or __denyd_at validate; or __denyd_at test' -o config -r -F -d 'config file'
complete -c denyd -n '__denyd_at ban' -o for -x -d 'ban length, such as 12h or 1d'
complete -c denyd -n '__denyd_at test 1' -F -a - -d 'standard input'
