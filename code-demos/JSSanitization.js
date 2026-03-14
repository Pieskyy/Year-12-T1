
const sanitized = {
    html: input.replace(/[&<>"]/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'})[char]),
    text: input.replace(/[<>]/g, ''),
    filename: input.replace(/[\\/*?:"<>|]/g, '_').replace(/\.\./g, ''),
    sql: input.replace(/'/g, "''")
};