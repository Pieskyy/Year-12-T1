import re

def validate_input(value, field_type):
    validators = {
        'email': r'^[^\s@]+@[^\s@]+\.[^\s@]+$',
        'phone': r'^\d{3}-\d{3}-\d{4}$', 
        'username': r'^[a-zA-Z0-9_]{3,20}$'
    }
    
    if field_type in validators:
        return bool(re.match(validators[field_type], value))
    return False