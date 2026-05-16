document.addEventListener('DOMContentLoaded', () => {
    // On écoute les clics pour savoir quel bouton a été utilisé
    let lastClickedButton = null;
    document.body.addEventListener('click', (e) => {
        if (e.target.tagName === 'BUTTON' && e.target.type === 'submit') {
            lastClickedButton = e.target;
        }
    });

    // Intercepter les formulaires
    document.body.addEventListener('submit', async (e) => {
        const form = e.target;
        if (form.method.toLowerCase() === 'post') {
            e.preventDefault();
            
            const formData = new FormData(form);
            
            // CORRECTIF : Si un bouton a été cliqué, on ajoute son nom et sa valeur manuellement
            if (lastClickedButton && lastClickedButton.name && lastClickedButton.form === form) {
                formData.append(lastClickedButton.name, lastClickedButton.value);
            }

            submitForm(form, formData);
        }
    });

    window.addEventListener('popstate', (e) => {
        if (e.state && e.state.url) loadPage(e.state.url, false);
    });
});

async function loadPage(url, pushToHistory = true) {
    showLoading();
    try {
        const response = await fetch(url);
        const html = await response.text();
        updateContainer(html);
        if (pushToHistory) window.history.pushState({ url }, '', url);
    } catch (error) {
        console.error("Erreur de chargement :", error);
    } finally {
        hideLoading();
    }
}

async function submitForm(form, formData) {
    showLoading();
    try {
        const response = await fetch(form.action, {
            method: 'POST',
            body: formData
        });
        const html = await response.text();
        updateContainer(html);
    } catch (error) {
        console.error("Erreur de soumission :", error);
    } finally {
        hideLoading();
    }
}

function updateContainer(htmlString) {
    const parser = new DOMParser();
    const doc = parser.parseFromString(htmlString, 'text/html');
    
    // Utilise .app-wrapper ou main selon ta structure
    const newContent = doc.querySelector('.app-wrapper') || doc.querySelector('main');
    const target = document.querySelector('.app-wrapper') || document.querySelector('main');

    if (newContent && target) {
        target.innerHTML = newContent.innerHTML;
        console.log("Mise à jour réussie");
    } else {
        console.error("Zone de contenu introuvable dans la réponse.");
        // Pour aider au debug, on affiche ce que le serveur a renvoyé
        console.log("Réponse serveur :", htmlString);
    }
}