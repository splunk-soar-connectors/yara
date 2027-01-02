# This source file is yara_connector.py.
#
# Copyright (c) 2023-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.

import io
import re
import stat
import sys
import zipfile
from pathlib import Path, PurePath
from typing import Any, Optional

import requests
from phantom import vault
from phantom.action_result import ActionResult
from phantom.app import APP_ERROR, APP_SUCCESS
from phantom.base_connector import BaseConnector

import yara
import yara_config


def _contained_source(path: Path, state_dir: Path) -> Optional[Path]:
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    return resolved if resolved.is_relative_to(state_dir) else None


def _is_legacy_compiled_rules(path: Path, state_dir: Path) -> bool:
    if not re.fullmatch(r"[0-9a-f]{128}", path.stem):
        return False
    try:
        if path.parent != state_dir and not path.parent.samefile(state_dir):
            return False
        if not stat.S_ISREG(path.stat().st_mode):
            return False
        with path.open("rb") as source:
            header = source.read(4)
        # An interrupted write by the shipped connector can leave an incomplete header.
        return header == b"YARA" or (not path.suffix and header in (b"Y", b"YA", b"YAR"))
    except OSError:
        return False


class RetVal(tuple):
    def __new__(cls, val1, val2=None) -> tuple[bool, Any]:
        return tuple.__new__(RetVal, (val1, val2))


class YaraConnector(BaseConnector):
    def __init__(self) -> None:
        super().__init__()
        self._state = None
        self.state_dir: str = ""

    def _return_with_message(
        self,
        message: str = "",
        action_result: ActionResult = None,
        status: bool = APP_SUCCESS,
    ) -> RetVal:
        self.save_progress(message)
        return RetVal(action_result.set_status(status, message), None)

    def _fetch_yara_source(self, location: str = "") -> None:
        """
        Accept some location read from _reserved_environment_variables
        and download its contents.  This allows an asset to be comprised of
        multiple sources, store any URLs containing credentials as secrets
        and download all content
        """

        response = requests.get(location)
        if not response.ok:
            raise Exception(response.text)

        if self.get_action_identifier() == "test_connectivity":
            self.save_progress(f"Connected successfully to {location}")
            return

        if response.headers.get("Content-Type", "").find("application/zip") > -1:
            self.save_progress("Extracting downloaded zip")
            with zipfile.ZipFile(io.BytesIO(response.content)) as zip:
                zip.extractall(path=self.state_dir)

        if response.headers.get("Content-Type", "").find("text/plain") > -1:
            self.save_progress(f"Writing fetched file to {self.state_dir}")
            with open(
                PurePath(
                    self.state_dir, location.rsplit("/", maxsplit=1)[-1].split("?", maxsplit=1)[0]
                ),
                "wb",
            ) as filename:
                filename.write(response.content)

    def _handle_update_yara_sources(self) -> RetVal:
        """
        Doubles as test connectivity function.  _fetch_yara_source will short-circuit
        and return before overwriting any files.
        """

        action_result = self.add_action_result(ActionResult())
        self.save_progress(f"In action handler for: {self.get_action_identifier()}")
        env_vars = self.get_config().get("_reserved_environment_variables", {})

        if env_vars:
            for _, source in enumerate(env_vars):
                location = env_vars.get(source, {}).get("value", None)
                try:
                    self._fetch_yara_source(location)
                except Exception as error:
                    message = f"Connection to {source}|{location} failed with {error}"
                    return self._return_with_message(message, action_result, APP_ERROR)
        else:
            message = "No asset environment variables configured.  Add URL sources to fetch!"
            return self._return_with_message(message, action_result, APP_ERROR)

        message = "Connected to all sources!"
        return self._return_with_message(message, action_result)

    def _handle_clear_yara_sources(self, param) -> RetVal:
        action_result = self.add_action_result(ActionResult(dict(param)))
        self.save_progress(f"In action handler for: {self.get_action_identifier()}")
        import shutil

        path = PurePath(param.get("path", ""))
        if path.is_absolute() or ".." in path.parts:
            return self._return_with_message(
                "The path must be relative to the connector state directory.",
                action_result,
                APP_ERROR,
            )

        state_dir = Path(self.state_dir).resolve(strict=True)
        source_dir = _contained_source(state_dir / path, state_dir)
        if source_dir is None:
            return self._return_with_message(
                "The path must be inside the connector state directory.",
                action_result,
                APP_ERROR,
            )

        for file in source_dir.iterdir():
            if _contained_source(file, state_dir) is None:
                continue
            if not file.name.endswith("state.json"):
                try:
                    self.save_progress(f"Clearing structure at {file}")
                    action_result.add_data({"name": file.name, "directory": True})

                    shutil.rmtree(str(file))
                except NotADirectoryError:
                    file.unlink(missing_ok=True)
                    action_result.add_data({"name": file.name, "directory": False})
                except Exception as error:
                    return self._return_with_message(
                        f"Failed removing files -- {error}", action_result, APP_ERROR
                    )
        return self._return_with_message("Cleaned up!", action_result)

    def _handle_list_yara_sources(self, param) -> RetVal:
        """
        List all directories in app's state_dir unless user has provided
        param.get("extension").  If it is provided, limit search to
        the files and directories matched in the provided glob.

        Optionally, set stat_info to get os.stat_result info for each file
        found.
        """

        action_result = self.add_action_result(ActionResult(dict(param)))
        self.save_progress(f"In action handler for: {self.get_action_identifier()}")
        extension: str = param.get("path", "*")
        pattern = PurePath(extension)
        if pattern.is_absolute() or ".." in pattern.parts:
            return self._return_with_message(
                "The path must be a relative pattern inside the connector state directory.",
                action_result,
                APP_ERROR,
            )

        state_dir = Path(self.state_dir).resolve(strict=True)
        for file in state_dir.glob(extension):
            resolved = _contained_source(file, state_dir)
            if resolved is None or _is_legacy_compiled_rules(file, state_dir):
                continue
            if not file.name.endswith("state.json"):
                file_info = {}
                if param.get("stat_info", False):
                    file_info = resolved.stat()
                action_result.add_data(
                    {
                        **{"name": str(Path(file))},
                        **{
                            key: getattr(file_info, key)
                            for key in dir(file_info)
                            if key.startswith("st_")
                        },
                    }
                )

        return self._return_with_message("Listed sources!", action_result)

    def _handle_test_connectivity(self, param) -> RetVal:
        self.save_progress(f"In action handler for: {self.get_action_identifier()}")

        self.save_progress("Calling update_sources as both actions use the same endpoint")
        return self._handle_update_yara_sources(param)

    def _handle_yara_scan(self, param) -> RetVal:
        """
        Compile rule sources from yara_path in self.state_dir, defaulting to **/*.yar.

        scan_dir is the target of our yara search. If not provided, we're expecting
        a container_id to use for looking up the contents of a vault for scanning.

        Optionally, set a boolean for whether or not the include directive should
        be allowed when yara compiles any specified files.
        """

        action_result = self.add_action_result(ActionResult(dict(param)))
        self.save_progress(f"In action handler for: {self.get_action_identifier()}")
        state_dir = Path(self.state_dir)
        yara.set_config(**vars(yara_config.YaraConfig.from_params(param)))
        try:
            rules = yara.compile(
                filepaths={
                    file.name: str(file)
                    for file in state_dir.glob(param.get("yara_path", "**/*.yar"))
                    if not _is_legacy_compiled_rules(file, state_dir)
                },
                includes=param.get("use_includes", False),
            )
        except NotImplementedError as error:
            self.save_progress("You cannot use non-relative path patterns here!")
            return self._return_with_message(str(error), action_result, APP_ERROR)

        if param.get("scan_dir", None) and param.get("vault_id", None):
            self._return_with_message(
                "You can only specify one of scan_dir and vault_id here.",
                action_result,
                APP_ERROR,
            )

        scan_location: str = param.get("scan_dir", vault.vault_info(vault_id=param.get("vault_id")))
        self.save_progress(f"Scanning {scan_location} with compiled Yara rules")
        for file in Path(scan_location).glob("**/*"):
            if not file.is_dir():
                try:
                    self.save_progress(f"Scanning {file}")
                    matches = rules.match(
                        filepath=str(file.resolve()),
                        fast=param.get("fast_mode", False),
                        timeout=param.get("timeout", 60),
                    )
                    if matches:
                        for match in matches:
                            self.save_progress(f"Found match for {match.rule}")
                            action_result.add_data(
                                {
                                    "rule": match.rule,
                                    "namespace": match.namespace,
                                    "tags": match.tags,
                                    "meta": match.meta,
                                    "strings": match.strings,
                                    "file": str(file),
                                }
                            )
                except yara.TimeoutError:
                    message = (
                        f"Timeout when scanning {file}.  Specify a larger timeout and try again."
                    )
                    return self._return_with_message(message, action_result, APP_ERROR)

        return self._return_with_message(f"Finished scanning {scan_location}", action_result)

    def handle_action(self, param: dict[str, Any]) -> RetVal:
        ret_val = APP_SUCCESS

        action_id = self.get_action_identifier()
        self.debug_print("action_id ", action_id)

        if action_id == "yara_scan":
            ret_val = self._handle_yara_scan(param)

        if action_id == "list_yara_sources":
            ret_val = self._handle_list_yara_sources(param)

        if action_id == "clear_yara_sources":
            ret_val = self._handle_clear_yara_sources(param)

        if action_id == "update_yara_sources":
            ret_val = self._handle_update_yara_sources(param)

        if action_id == "test_connectivity":
            # Not a typo.  This will return early if running test_connectivity
            ret_val = self._handle_test_connectivity(param)

        return ret_val

    def initialize(self) -> bool:
        self._state = self.load_state()
        self.state_dir = self.get_state_dir()

        return APP_SUCCESS

    def finalize(self) -> bool:
        self.save_state(self._state)
        return APP_SUCCESS


def main():
    import argparse
    import json

    argparser = argparse.ArgumentParser()

    argparser.add_argument("input_test_json", help="Input Test JSON file")
    argparser.add_argument("-u", "--username", help="username", required=False)
    argparser.add_argument("-p", "--password", help="password", required=False)
    argparser.add_argument(
        "-v", "--verify", action="store_true", help="verify", required=False, default=False
    )

    args = argparser.parse_args()
    session_id = None

    username = args.username
    password = args.password
    verify = args.verify

    if username is not None and password is None:
        # User specified a username but not a password, so ask
        import getpass

        password = getpass.getpass("Password: ")

    if username and password:
        try:
            login_url = YaraConnector._get_phantom_base_url() + "/login"

            print("Accessing the Login page")
            r = requests.get(login_url, verify=verify)
            csrftoken = r.cookies.get("csrftoken", None)

            data = {
                "username": username,
                "password": password,
                "csrfmiddlewaretoken": csrftoken,
            }

            headers = {"Cookie": f"csrftoken={csrftoken}", "Referer": login_url}

            print("Logging into Platform to get the session id")
            r2 = requests.post(login_url, verify=verify, data=data, headers=headers)
            session_id = r2.cookies.get("sessionid")
        except Exception as e:
            print(f"Unable to get session id from the platform. Error: {e}")
            sys.exit(1)

    with open(args.input_test_json) as filename:
        in_json = json.load(filename)
        print(json.dumps(in_json, indent=4))

        connector = YaraConnector()
        connector.print_progress_message = True

        if session_id is not None:
            in_json["user_session_token"] = session_id
            connector._set_csrf_info(csrftoken, headers["Referer"])  # type: ignore  # Pylance

        ret_val = connector._handle_action(json.dumps(in_json), None)
        print(json.dumps(json.loads(ret_val), indent=4))

    sys.exit(0)


if __name__ == "__main__":
    main()
