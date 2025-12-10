document.addEventListener('DOMContentLoaded', () => {
    const dropZone = document.getElementById('dropZone');
    const fileInput = document.getElementById('fileInput');
    const uploadForm = document.getElementById('uploadForm');
    const submitBtn = document.getElementById('submitBtn');
    const submitText = document.getElementById('submitText');
    const loadingSpinner = document.getElementById('loadingSpinner');
    const results = document.getElementById('results');
    const errorMessage = document.getElementById('errorMessage');
    const fileList = document.getElementById('fileList');
    const fileListItems = document.getElementById('fileListItems');
    const successMessage = document.getElementById('successMessage');
    const successText = document.getElementById('successText');
    const emptyState = document.getElementById('emptyState');
    const toggleHashesBtn = document.getElementById('toggleHashesBtn');
    const refreshBtn = document.getElementById('refreshBtn');
    
    // Tab switching
    const tabTriggers = document.querySelectorAll('.tab-trigger');
    const tabContents = document.querySelectorAll('.tab-content');
    
    tabTriggers.forEach(trigger => {
        trigger.addEventListener('click', () => {
            const tabName = trigger.dataset.tab;
            
            // Update active tab
            tabTriggers.forEach(t => t.classList.remove('active'));
            trigger.classList.add('active');
            
            // Show corresponding content
            tabContents.forEach(content => {
                content.classList.remove('active');
                if (content.id === `${tabName}-tab`) {
                    content.classList.add('active');
                }
            });
        });
    });

    // Show/hide hashes toggle
    let showHashes = true;
    if (toggleHashesBtn) {
        toggleHashesBtn.addEventListener('click', () => {
            showHashes = !showHashes;
            const hashValues = document.querySelectorAll('.hash-value');
            hashValues.forEach(hash => {
                if (showHashes) {
                    hash.style.filter = 'none';
                    toggleHashesBtn.querySelector('span').textContent = 'Hide Hashes';
                } else {
                    hash.style.filter = 'blur(4px)';
                    toggleHashesBtn.querySelector('span').textContent = 'Show Hashes';
                }
            });
        });
    }

    // Refresh button
    if (refreshBtn) {
        refreshBtn.addEventListener('click', () => {
            // Switch to Files tab to show results
            const filesTab = document.querySelector('[data-tab="files"]');
            if (filesTab) {
                filesTab.click();
            }
        });
    }

    // Drag and drop handlers
    dropZone.addEventListener('dragover', (e) => {
        e.preventDefault();
        dropZone.classList.add('dragover');
    });

    dropZone.addEventListener('dragleave', () => {
        dropZone.classList.remove('dragover');
    });

    dropZone.addEventListener('drop', (e) => {
        e.preventDefault();
        dropZone.classList.remove('dragover');
        
        const files = e.dataTransfer.files;
        if (files.length > 0) {
            fileInput.files = files;
            handleFileSelect();
        }
    });

    fileInput.addEventListener('change', handleFileSelect);

    function handleFileSelect() {
        const file = fileInput.files[0];
        if (file) {
            if (!file.name.toLowerCase().endsWith('.zip')) {
                showError('Please select a .zip file');
                submitBtn.disabled = true;
                return;
            }
            
            // Show file list
            fileList.style.display = 'block';
            fileListItems.innerHTML = '';
            const fileItem = document.createElement('div');
            fileItem.className = 'file-list-item';
            fileItem.innerHTML = `
                <span>&gt;</span>
                <span>${file.name}</span>
                <span style="color: #6b7280;">(${(file.size / 1024).toFixed(2)} KB)</span>
            `;
            fileListItems.appendChild(fileItem);
            
            submitBtn.disabled = false;
            hideError();
        }
    }

    uploadForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        
        const file = fileInput.files[0];
        if (!file) {
            showError('Please select a file');
            return;
        }

        // Show loading state
        submitBtn.disabled = true;
        submitText.textContent = 'Verifying...';
        loadingSpinner.style.display = 'inline-block';
        results.style.display = 'none';
        successMessage.style.display = 'none';
        hideError();

        const formData = new FormData();
        formData.append('file', file);

        try {
            const response = await fetch('/api/verification/upload', {
                method: 'POST',
                body: formData
            });

            // Check if response is ok before parsing JSON
            let data;
            try {
                const text = await response.text();
                if (!text) {
                    throw new Error('Empty response from server');
                }
                data = JSON.parse(text);
            } catch (parseError) {
                console.error('Failed to parse response:', parseError);
                throw new Error(`Server returned invalid response (Status: ${response.status}). Check server console for details.`);
            }

            if (!response.ok) {
                // Show detailed error message
                const errorMsg = data.error || 'Verification failed';
                const errors = data.errors || [];
                const fullError = errors.length > 0 
                    ? `${errorMsg}\n\n${errors.join('\n')}`
                    : errorMsg;
                throw new Error(fullError);
            }

            // Validate response data before displaying
            if (!data || typeof data !== 'object') {
                throw new Error('Invalid response data from server');
            }

            // Show success message
            successMessage.style.display = 'flex';
            successText.textContent = `Successfully uploaded ${file.name}!`;
            
            // Switch to Files tab and show results
            setTimeout(() => {
                const filesTab = document.querySelector('[data-tab="files"]');
                if (filesTab) {
                    filesTab.click();
                }
                displayResults(data);
            }, 1000);

        } catch (error) {
            console.error('Upload error:', error);
            const errorMessageText = error.message || 'An error occurred during verification';
            showError(errorMessageText);
        } finally {
            submitBtn.disabled = false;
            submitText.textContent = 'Upload Files';
            loadingSpinner.style.display = 'none';
        }
    });

    function displayResults(data) {
        // Hide empty state
        if (emptyState) {
            emptyState.style.display = 'none';
        }
        
        // Status badge
        const statusBadge = document.getElementById('statusBadge');
        statusBadge.textContent = data.verification_status.toUpperCase();
        statusBadge.className = `status-badge ${data.verification_status}`;

        // Basic info
        document.getElementById('resultFileName').textContent = data.file_name || 'N/A';
        document.getElementById('resultStatus').textContent = data.verification_status || 'unknown';
        document.getElementById('resultScore').textContent = `${data.security_score || 0}/100`;
        document.getElementById('resultHash').textContent = data.sha256_hash || 'N/A';
        document.getElementById('resultSignature').textContent = 
            data.signature_valid ? '✓ Valid' : '✗ Invalid';

        // Threats
        const threatsSection = document.getElementById('threatsSection');
        const threatsList = document.getElementById('threatsList');
        if (data.threats_detected && data.threats_detected.length > 0) {
            threatsList.innerHTML = '';
            data.threats_detected.forEach(threat => {
                const li = document.createElement('li');
                li.textContent = threat;
                threatsList.appendChild(li);
            });
            threatsSection.style.display = 'block';
        } else {
            threatsSection.style.display = 'none';
        }

        // Errors
        const errorsSection = document.getElementById('errorsSection');
        const errorsList = document.getElementById('errorsList');
        if (data.errors && data.errors.length > 0) {
            errorsList.innerHTML = '';
            data.errors.forEach(error => {
                const li = document.createElement('li');
                li.textContent = error;
                errorsList.appendChild(li);
            });
            errorsSection.style.display = 'block';
        } else {
            errorsSection.style.display = 'none';
        }

        // Verification details (including recommendations when available)
        const verificationDetails = document.getElementById('verificationDetails');
        const detailsData = {
            ...data.verification_details,
            // Include recommendations in expandable details
            ...(data.recommendations && data.recommendations.length > 0 && { recommendations: data.recommendations }),
            // Include other metadata if useful
            ...(data.ai_powered !== undefined && { ai_powered: data.ai_powered }),
        };
        verificationDetails.textContent = JSON.stringify(detailsData, null, 2);

        // Show results
        results.style.display = 'block';
        results.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }

    function showError(message) {
        errorMessage.textContent = message;
        errorMessage.style.display = 'block';
    }

    function hideError() {
        errorMessage.style.display = 'none';
    }
});
