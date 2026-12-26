# Changes

## 1.3.0

- **Prefetch, BAM and Amcache as plain lists.** Each of the three opens as its own list, one record a line, in
  place. Amcache's driver list is read too.
- **Every file a Prefetch record names.** The files a program opened as it started are listed with it. Unsigned
  program code under another kind of name, such as a library called `notes.txt`, is flagged.
- **Choose what to scan.** The start page lists every source and each can be left out of a scan. One Sources filter
  replaces the four source buttons. The start page also says when this boot began, when the user signed in and
  since when the game has been running.
- **Three levels: Flagged, Listed, Background.** A finding's level comes from what it means, not from which check
  made it. Badges and counts are Flagged only.
- **Records from before the period stay out of the way.** An opened program folds its records from before the
  period under one line. A journal deletion or an antivirus exclusion older than the period is marked "Before this
  period" in yellow instead of red. Nothing is dropped and no level changes.
- **More tampering checks.** BAM keys with access denied to someone, BAM falling behind Prefetch, a BAM key that is
  gone, Prefetch files that are copies of each other, read-only event log files, the Prefetch settings key written
  long after Windows started, and registry key times that fall on a whole second.
- **More run records.** Scheduled tasks with their last run, result and action. Three registry lists that name
  programs that were running: Search jump-list data, RADAR's diagnosed applications and the Tracing keys.
- **A calmer Commands list.** A script that Windows logged in parts is one row again. Code PowerShell writes for
  itself sits under a "hidden" switch unless a rule matched it. Rules match where a command begins and need an
  action, so a command that is only text inside a quoted string is skipped.
- **History that cannot be dated out of the period.** History lines with no time of their own are given a "not
  after" time from their file. Setting that file's date back no longer takes them out of the period. The game's
  access token is hidden wherever a command line is shown or exported.
- **Java agent check.** It reads the game's environment, argument files and jar manifest. "Not found" and "could
  not be looked at" are told apart.
- **Times and colours.** One time form everywhere, and hovering a time shows how long ago it was. Red is a sign of
  a cheat or tampering, including missing and unsigned files. Yellow is in between. Normal rows have no colour.
- **Paths.** Paths are shown in the spelling they have on disk. Right-click a list to copy every shown path
  (Ctrl+Shift+C) or save them to a file (Ctrl+Shift+S). Enter opens the row's file with every source, Ctrl+L opens
  its folder.
- **Faster, lighter, smaller.** On the test PC a scan without administrator rights takes about half the time it
  did. Memory use during a scan peaks under 200 MB where it used to reach about 1.6 GB. The exe is 60 MB, down
  from 63 MB.
- **Fixes.** A scan is called "custom rules" only when a rule was changed. A menu closes when its button is pressed
  again, and so does the rules editor under Customize. A deleted folder is one row, not one row per file. "Last
  run" of a program started as administrator no longer shows the time of the newest administrator prompt. A
  program that only opened the game's libraries is not listed as a game. Prefetch file names with a space are
  read. The Store version of Notepad is no longer flagged. A crafted history line can no longer make the scan
  hang. Reports saved by older versions open again.

## 1.2.0

- **Deleted BAM entries are read back.** Run as administrator, History Parser reads the registry file on disk and
  lists BAM entries that were deleted, flagged unless Windows' own clean-up explains them (the program was not run
  for 7 days, or its file was gone before the last boot).
- **Files picked in Open and Save dialogs.** The last 20 exe, dll, jar, script and archive files picked per file
  type, and which programs showed a dialog. The library chosen in an injector's file box stays listed after the file
  is gone. Only the newest pick of each list is dated.
- **Who deleted the change journal.** When a USN journal was deleted or recreated, the process that asked for it and
  the time are shown, if Windows logged the request. It is one finding with the deletion, not a second one.
- **Programs on a volume with no drive letter.** Such a volume is hidden from Explorer. Programs that ran from one
  now get a path that can be opened, are hashed and are flagged. A record about a volume that is not connected now
  says so instead of showing a device name.
- **Virtual disks.** A .vhd or .vhdx file attached as a disk and removed again is listed with the USB history.
- **The setup-environment switch.** The registry key `Control\MiniNT`, which stops Windows writing events without
  stopping the event log service, is checked and flagged.
