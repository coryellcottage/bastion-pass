import os
import sys
import csv
import toga
import json
import random
import logging
import asyncio
import functools
import json_repair
from pathlib import Path
from cryptography.fernet import Fernet

if sys.platform.lower() == "android" or "window" in sys.platform.lower():
    from tatogalib.system.clipboard import Clipboard

else:
    import pyperclip
    
offset_data = [
        "a",
        "b",
        "c",
        "d",
        "e",
        "f",
        "g",
        "h",
        "i",
        "j",
        "k",
        "l",
        "m",
        "n",
        "o",
        "p",
        "q",
        "r",
        "s",
        "t",
        "u",
        "v",
        "w",
        "x",
        "y",
        "z",
        "A",
        "B",
        "C",
        "D",
        "E",
        "F",
        "G",
        "H",
        "I",
        "J",
        "K",
        "L",
        "M",
        "N",
        "O",
        "P",
        "Q",
        "R",
        "S",
        "T",
        "U",
        "V",
        "W",
        "X",
        "Y",
        "Z",
        "1",
        "2",
        "3",
        "4",
        "5",
        "6",
        "7",
        "8",
        "9",
        "0",
        "_",
        "-",
        "!",
        " "
    ]
logger = logging.getLogger()
logger.setLevel(logging.DEBUG)

def recover_key(backup_phrase: list) -> str:
    recovered_key = ""

    for word in backup_phrase:
        # word = word.replace(" ", "").replace('"', "")

        if word == '':
            del backup_phrase[backup_phrase.index(word)]

        elif word.isnumeric() is True or word == "-" or word == "=":
            recovered_key += word

        else:
            if word[-1] == "!":
                recovered_key += word[0].title()

            else:
                recovered_key += word[0]

    return recovered_key


def add_to_screen(widgets_to_add: tuple, box_to_add_to: toga.Box, clear_box_contents: bool = False) -> str:
    if clear_box_contents:
        box_to_add_to.clear()

    [box_to_add_to.add(widget) for widget in widgets_to_add]

    return "Added widgets to screen"


def load_env(env_path, env_object: os._Environ) -> str:
    if not os.path.exists(env_path):
        return "Env path doesn't exist"

    with open(env_path, mode="r") as env_file:
        env_data = json_repair.load(env_file)

    if not hasattr(env_data, "keys"):
        return "Invalid data type saved"

    for key in env_data.keys():
        env_object[key] = env_data[key]

    return "Loaded environment"


def check_password(entered_password: str, saved_password: str, password_cipher: Fernet=None) -> str:
    if password_cipher.decrypt(saved_password).decode() == entered_password:
        return "Correct password entered"

    else:
        return "Incorrect password entered"


def load_user_data(password_file_path: Path) -> str | dict:
    if not password_file_path.exists():
        return "Password file path doesn't exist"

    user_data = json_repair.from_file(password_file_path)

    if user_data == "":
        return "Invalid data saved"

    return user_data


def create_new_user(user_data_path: str, user: str, password: str, main_cipher: Fernet or str) -> str:
    encryption_key = Fernet.generate_key()
    cipher = Fernet(encryption_key)

    if Path(user_data_path).exists():
        return "User already exists"

    if isinstance(main_cipher, Fernet):
        user_data = {
            user: cipher.encrypt(password.encode()).decode(),
            "key": main_cipher.encrypt(encryption_key).decode()
        }

    elif isinstance(main_cipher, str):
        data = encrypt_data(data_to_encrypt=encryption_key)

        user_data = {
            user: cipher.encrypt(password.encode()).decode(),
            "key": data["encrypted_data"],
            "iv": data["iv_used"]

        }

    else:
        return "Couldn't encrypt password"

    os.mkdir(user_data_path)

    with open(Path(user_data_path, ".passwords.json"), mode="w") as data_file:
        json.dump(user_data, data_file, indent=4)

    return "Successfully created new user"


def copy_to_clipboard(data_to_copy: str):
    if sys.platform.lower() == "android" or "window" in sys.platform.lower():
        cb = Clipboard.get_clipboard()

        cb.set_text(data_to_copy)

        return "Successfully copied to clipboard"

    elif sys.platform.lower() == "linux" or sys.platform.lower() == "freebsd" or sys.platform.lower() == "macos":
        pyperclip.copy(data_to_copy)

        return "Successfully copied to clipboard"

    else:
        return "Can't copy to clipboard. Unsupported OS"

def get_main_key():
    if Path(toga.App.app.paths.data, ".env").exists():
        env = json_repair.from_file(Path(toga.App.app.paths.data, ".env"))

    else:
        env = {}

    if env == "":
        env = {}

    if sys.platform == "android":
        from java.security import KeyStore
        from javax.crypto import KeyGenerator
        from android.security.keystore import KeyProperties, KeyGenParameterSpec

        key_generator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            "AndroidKeyStore"
        )

        key_generator.init(
            KeyGenParameterSpec.Builder(
                "PYPASS_MAIN_KEY",
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
            )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(False)
            .build()
        )

        key_store = KeyStore.getInstance("AndroidKeyStore")
        key_store.load(None)

        if key_store.containsAlias("PYPASS_MAIN_KEY"):
            key = key_store.getKey("PYPASS_MAIN_KEY", None)

        elif not key_store.containsAlias("PYPASS_MAIN_KEY") and env.get("MAIN_KEY") is not None:
            key = env["MAIN_KEY"]

        else:
            key = key_generator.generateKey()

        if env.get("MAIN_KEY") is not None:
            del env["MAIN_KEY"]

            with open(Path(toga.App.app.paths.data, ".env"), mode="w") as env_file:
                json.dump(env, env_file)

    else:
        import keyring

        if (keyring.get_password("PYPASS","MAIN_KEY") is None and env.get("FIRST_RUN") == "true") or (keyring.get_password("PYPASS","MAIN_KEY") is None and env.get("FIRST_RUN") is None):

            key = Fernet.generate_key().decode()
            keyring.set_password("PYPASS", "MAIN_KEY", key)

        elif "MAIN_KEY" in env.keys() and env.get("FIRST_RUN") == "false":
            key = env["MAIN_KEY"]
            keyring.set_password("PYPASS", "MAIN_KEY", key)

            del env["MAIN_KEY"]
            with open(Path(toga.App.app.paths.data, ".env"), mode="w") as env_file:
                json.dump(env, env_file)

        else:
            key = keyring.get_password("PYPASS", "MAIN_KEY")

    return key


def decrypt_data(data_to_decrypt: bytes, key_to_use: str="main_key", iv=None) -> str:
    if key_to_use == "main_key":
        decryption_key = get_main_key()

    else:
        decryption_key = key_to_use

    if sys.platform.lower() == "android" and key_to_use == "main_key":
        from java.util import Base64
        from javax.crypto import Cipher
        from javax.crypto.spec import GCMParameterSpec
        decryption_iv = Base64.getDecoder().decode(iv)

        decryption_cipher = Cipher.getInstance("AES/GCM/NoPadding")
        decryption_cipher.init(
            Cipher.DECRYPT_MODE,
            decryption_key,
            GCMParameterSpec(
                128,
                decryption_iv
            )
        )

        encrypted_decoded = Base64.getDecoder().decode(data_to_decrypt)
        decrypted_bytes_data = decryption_cipher.doFinal(encrypted_decoded)

        return bytes(decrypted_bytes_data).decode()

    else:
        # Implement logic for desktop OS's
        decrypted_data = Fernet(decryption_key).decrypt(data_to_decrypt)

        if isinstance(decrypted_data, bytes):
            decrypted_data = decrypted_data.decode()

        return decrypted_data

def encrypt_data(data_to_encrypt: str or bytes, key_to_use: str ="main_key") -> dict:
    if key_to_use == "main_key":
        encryption_key = get_main_key()

    else:
        encryption_key = key_to_use


    if isinstance(data_to_encrypt, str) == True:
        data_to_encrypt = data_to_encrypt.encode()

    assert isinstance(data_to_encrypt, bytes)

    if sys.platform == "android" and key_to_use == "main_key":
        from java.util import Base64
        from javax.crypto import Cipher

        cipher_instance = Cipher.getInstance("AES/GCM/NoPadding")
        cipher_instance.init(Cipher.ENCRYPT_MODE, encryption_key)
        cipher_iv = cipher_instance.getIV()
        encrypted_text = cipher_instance.doFinal(data_to_encrypt)
        encrypted_base64 = Base64.getEncoder().encodeToString(encrypted_text)
        iv_base64 = Base64.getEncoder().encodeToString(cipher_iv)

        return {
            "encrypted_data": encrypted_base64,
            "iv_used": iv_base64
        }

    else:
        encrypted_data = Fernet(encryption_key).encrypt(data_to_encrypt)
        return {
            "encrypted_data": encrypted_data,
            "iv_used": None
        }

def offset_string(string_to_offset: str, data_offset: int = 0):
    if data_offset == 0:
        data_offset = random.randint(1, len(offset_data))

    string_offset = ""

    for character in string_to_offset:
        try:
            string_offset += str(offset_data.index(character) + data_offset)

            if character.isupper():
                string_offset += "U"

        except ValueError:
            string_offset += str(character + "!")

        finally:
            string_offset += " "

    return (string_offset, data_offset)

def deoffset_string(string_to_deoffset: str, data_offset: int):
    deoffset_data = ""

    for character_data in string_to_deoffset.split(" "):
        if character_data == "":
            continue

        print(f"Character data is: {character_data}")

        if character_data[-1] == "!":
            deoffset_data += str(character_data[:-1]).replace("[", "").replace("]", "").replace("'", "").replace(",", "")

        elif character_data[-1] == "U":
            deoffset_data += offset_data[int(str(character_data[:-1]).replace("[", "").replace("]", "").replace("'", "").replace(",", "")) - data_offset].upper()

        else:
            deoffset_data += offset_data[int(character_data) - data_offset]

    return deoffset_data

def import_from_file(path: Path, file_pattern: list):
    """
    Import passwords from a given file
    Parameters:
        path: Path - The file path of the file to import passwords from
        file_pattern: list - The pattern to look for, e.g.:
            [
                "ignore"
                "service"
                "username"
                "password"
                "ignore"
            ]
    """
    if path is None or not path.exists():
        return "Path nonexistent"

    with open(path) as import_file:
        file_data = import_file.read().split("\n")

    pattern_header: str = ""

    for pattern_item in file_pattern:
        if "header" in pattern_item:
            pattern_header: str = str(pattern_item.split(" ")[1:]).replace("[", "").replace("]", "").replace(",", "").replace("'", "")
            del file_pattern[file_pattern.index(f"header {pattern_header}")]
            break

    ready_to_continue: bool = False

    service: str = ""
    username: str = ""
    password: str = ""

    imported_data: dict = {}
    position_in_pattern: int = 0

    logger.debug("Entering for loop.")
    for line in file_data:
        print(f"Ready to continue value: {ready_to_continue}")
        print(f"Header value: {pattern_header}")
        print(f"Line value: {line}")

        print(f"Header isn't empty string: {pattern_header != ''}")
        print(f"Line is equal in header: {str(line) == str(pattern_header)}")
        print(f"Header isn't an empty string and line equals header: {pattern_header != "" and line == pattern_header}")

        logger.debug("Determining whether or not to continue")
        logger.debug(f"Pattern header is: {pattern_header} and line is: {line}")
        if pattern_header != "" and line == pattern_header and ready_to_continue is False:
            # Header has been supplied and header has been reached in file
            logger.debug("Entered first condition.")
            ready_to_continue = True
            continue

        elif pattern_header == "" and ready_to_continue is False:
            logger.debug("Entered second condition.")
            # No header has been supplied, rely on ignore to determine what lines to ignore
            ready_to_continue = True

        elif pattern_header != "" and line != pattern_header and ready_to_continue is False:
            logger.debug("Entered third condition.")
            # Header has been supplied, but not reached yet
            continue

        else:
            print(f"Pattern header is: {pattern_header} and line is: {line}")
            logger.debug(f"Enter else statement.")

            if not ready_to_continue:
                continue

        print(f"Checking if script is ready: {ready_to_continue}")
        logger.debug(f"Checking if script is ready: {ready_to_continue}")

        if ready_to_continue:
            line_role = file_pattern[position_in_pattern]

            print("Line role: " + line_role)
            print("Line is: " + line)

            logger.debug("Line role: " + line_role)
            logger.debug("Line is: " + line)

            if position_in_pattern + 1 == len(file_pattern):
                position_in_pattern = 0

            else:
                position_in_pattern += 1

            if line_role == "ignore" or line == pattern_header:
                print(f"Imported data so far is: {imported_data}")
                logger.debug(f"Imported data so far is: {imported_data}")

                service = ""
                username = ""
                password = ""
                continue
            else:
                if line_role == "service":
                    service = line
                elif line_role == "username":
                    username = line
                elif line_role == "password":
                    password = line

                    # Header has not been supplied or header has been supplied and reached
                    if service not in imported_data.keys():
                        imported_data[service] = {
                            username: password
                        }

                    else:
                        imported_data[service][username] = password

                    ready_to_continue = False
                    continue

    return imported_data

def create_backup_phrase(phrase: str, wordlist: dict) -> list:
    backup_phrase = []
    index = 1

    for character in phrase:
        if character.isnumeric() is True or character == "-" or character == "=" or character == "_":
            string_to_append = character

        elif character.isupper():
            string_to_append = wordlist[character.upper()] + "!"

        else:
            string_to_append = wordlist[character.upper()]

        if not phrase.index(character) % 3 == 0:
            string_to_append += "    "

        backup_phrase.append(string_to_append)

        index += 1

    return backup_phrase

def export_to_file(user_data_path: Path, export_file: Path):
    user_data = load_user_data(user_data_path)

    if user_data == "Password file path doesn't exist":
        return "Unable to export password file. User data path doesn't exist."

    elif user_data == "Invalid data saved":
        return "Unable to export password file. User data is invalid."

    if "data" not in user_data.keys():
        return "Unable to export passwords to file. No passwords saved."

    else:
        user_data = user_data["data"]

    csv_data = []
    for service in user_data.keys():
        for username in user_data[service].keys():
            encrypted_password = user_data[service][username]["password"]
            encrypted_key = user_data[service][username]["key"]

            if sys.platform.lower() == "android":
                encryption_iv: str = user_data["data"][service][username]["iv"]
                encryption_key = decrypt_data(data_to_decrypt=encrypted_key.encode(), iv=encryption_iv)

            else:
                encryption_key: str = decrypt_data(data_to_decrypt=encrypted_key.encode())
                encryption_iv: str = ""

            decrypted_password = decrypt_data(data_to_decrypt=encrypted_password.encode(), key_to_use=encryption_key)

            csv_data.append(
                {
                    "service": service,
                    "username": username,
                    "password": decrypted_password,
                    "key": encryption_key,
                    "iv": encryption_iv,
                }
            )

    with open(export_file, mode="w", newline='') as export_file:
        writer = csv.DictWriter(export_file, fieldnames=["service", "username", "password", "key", "iv"])
        writer.writeheader()
        writer.writerows(csv_data)

def search_for_service(widget: toga.TextInput, data_path: Path):
    service = widget.value
    user_data = load_user_data(password_file_path=data_path)

    if user_data == "Password file path doesn't exist":
        return "Unable to search for service. Supplied password path doesn't exist."

    elif user_data == "Invalid data saved":
        return "Unable to search for service. Invalid user data is saved."

    if "data" not in user_data.keys():
        return "Unable to search for service. No passwords are saved."

    user_data = user_data["data"]
    found_services = []

    for saved_service in user_data.keys():
        if service in saved_service:
            found_services.append(saved_service)

    return found_services

def search_for_username(_, bastionpass_object, data_path: Path):
    username = bastionpass_object.search_data_part_input.value
    user_data = load_user_data(password_file_path=data_path)

    if user_data == "Password file path doesn't exist":
        return "Unable to search for service. Supplied password path doesn't exist."

    elif user_data == "Invalid data saved":
        return "Unable to search for service. Invalid user data is saved."

    if "data" not in user_data.keys():
        return "Unable to search for service. No passwords are saved."

    user_data = user_data["data"]
    found_usernames_list = []

    for saved_username in user_data[bastionpass_object.selected_service].keys():
        if username in saved_username:
            found_usernames_list.append(saved_username)

    return found_usernames_list

def get_service_details(widget: toga.Button, bastpass_object, data_path: Path):
    bastpass_object.search_data_part_input.value = ""
    service = widget.text

    try:
        # user_data = load_user_data(password_file_path=data_path)
        #
        # if "data" not in user_data.keys():
        #     return "No passwords saved"
        # else:
        #     user_data = user_data["data"]

        # service_usernames = user_data[service].keys()
        setattr(bastpass_object, "data_part_selected", "username")
        setattr(bastpass_object, "selected_service", service)

    except KeyError:
        return "Unable to search for service. Service doesn't exist."

    else:
        asyncio.run_coroutine_threadsafe(bastpass_object.handle_data_part_search(widget=widget), bastpass_object.loop)
        bastpass_object.handle_data_part_search(widget=widget)
        # username_list = []
        #
        # for username in service_usernames:
        #     username_button = toga.Button(
        #         text=username,
        #         style=bastpass_object.button_style,
        #         on_press=bastpass_object.handle_data_part_search,
        #     )
        #
        #     username_list.append(username_button)
        #
        # add_to_screen(
        #     widgets_to_add=tuple(username_list),
        #     box_to_add_to=bastpass_object.data_part_box,
        #     clear_box_contents=True
        # )

async def get_username_details(widget: toga.Button, bastpass_object, data_path: Path):
    username = widget.text

    try:
        user_data = load_user_data(password_file_path=data_path)

        if "data" not in user_data.keys():
            return "No passwords saved"
        else:
            user_data = user_data["data"]

    except KeyError:
        return "Unable to search for username. Username doesn't exist."

    else:
        setattr(bastpass_object, "selected_username", username)

        encrypted_password = user_data[bastpass_object.selected_service][username]["password"]
        encrypted_key = user_data[bastpass_object.selected_service][username]["key"].encode()

        if sys.platform.lower() == "android":
            encryption_iv: str = user_data[bastpass_object.selected_service][username]["iv"]
            encryption_key = decrypt_data(data_to_decrypt=encrypted_key, iv=encryption_iv)

        else:
            encryption_key: str = bastpass_object.main_fernet.decrypt(encrypted_key).decode()

        decrypted_password = decrypt_data(encrypted_password.encode(), key_to_use=encryption_key)
        await bastpass_object.display_password(decrypted_password=decrypted_password)

def get_logs(_=None, bastionpass_object=""):
    log_filename = Path(bastionpass_object.log_path.value, "bastionpass-" + str(bastionpass_object.logname_widget.value) + ".log")

    with open(log_filename) as log_file:
        log_contents = log_file.read()

    log_content_widget = toga.MultilineTextInput(
        readonly=True,
        value=log_contents,
        style=bastionpass_object.input_style
    )

    return_home_button = toga.Button(
        text="Return to Home Screen",
        style=bastionpass_object.button_style,
        on_press=bastionpass_object.return_to_home_screen
    )

    add_to_screen(
        widgets_to_add=(
            log_content_widget,
            return_home_button
        ),
        box_to_add_to=bastionpass_object.a_box,
        clear_box_contents=True
    )