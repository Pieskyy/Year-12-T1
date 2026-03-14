try {
    if (!data) throw new Error('Data required');
} catch (error) {
    console.error(error);
    document.getElementById('errorMessage').style.display = 'block';
    document.getElementById('errorMessage').textContent = error.message;
} finally {    console.log('Execution completed'); }