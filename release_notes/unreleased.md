# Breaking Changes

* On SOAR workers that select Python 3.13, YARA uses that runtime's glob behavior. Source listings can include files for a terminal `**`, omit files for a trailing slash, return paths in a different order, or skip a directory on an I/O error.
* On Python 3.13, a scan can select a different rule file when multiple source paths share the same basename. Scan traversal can also return matches in a different order.
* On Python 3.13, a `yara_path` ending in a slash selects directories only. A pattern such as `rules/*.yar/` can select no rule files and report success with no detections. Remove the trailing slash, as in `rules/*.yar`, and verify the updated scan with a sample that should match.
* A Python 3.13 scan can succeed with only the readable targets or rules after a directory I/O error. Later scans discover and compile the sources again.
* Listing and clearing skip source entries whose targets cannot be verified inside the connector state directory.
* Each scan compiles the selected rule sources in memory on every invocation and uses those rules for all targets. Upgrading can change detections if the current downloaded sources differ from the old compiled cache. Existing compiled cache files are skipped when listing or scanning sources and can be removed with **clear yara sources**.
* `max_strings_per_rule` now applies when compiling rules on the same scan invocation. After upgrading, previously accepted rules that exceed the configured limit can fail to compile.

# Features

* Added Python 3.13 support on compatible SOAR installations while retaining Python 3.9 support.

# Bug Fixes
