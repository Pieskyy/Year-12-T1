function validateInput(value, type) {
    const validators = {
        email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
        phone: /^\d{3}-\d{3}-\d{4}$/,
        username: /^[a-zA-Z0-9_]{3,20}$/
    };
    
    if (type === 'email' && !validators.email.test(value)) return false;
    if (type === 'phone' && !validators.phone.test(value)) return false;
    if (type === 'username' && !validators.username.test(value)) return false;
    return true;
}