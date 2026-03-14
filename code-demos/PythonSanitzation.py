import html
import re

sanitized = {
    'html': html.escape(input_string),
    'filename': re.sub(r'[\\/*?:"<>|]', '_', input_string).replace('..', ''),
    'sql': input_string.replace("'", "''"),
    'text': re.sub(r'[<>]', '', input_string)
}