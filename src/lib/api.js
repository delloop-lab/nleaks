export class ApiError extends Error {
  constructor(message, status = 0) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

async function request(path, options = {}) {
  let response;
  try {
    response = await fetch(path, options);
  } catch {
    throw new ApiError('Could not reach the NLeaks server. Check your connection and try again.', 0);
  }
  let data = null;
  const text = await response.text();
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!response.ok) {
    const message = data?.error
      || (response.status === 404 ? 'That report does not exist. Check the link, or run a new scan.'
        : response.status === 429 ? 'You’re scanning quickly. Wait a minute and try again.'
          : response.status >= 500 ? 'NLeaks had a problem starting that scan. Try again in a moment.'
            : `That request did not work (error ${response.status}).`);
    throw new ApiError(message, response.status);
  }
  return data;
}

export function startScan(target) {
  return request('/api/scans', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target }),
  });
}

export function uploadScan(file) {
  const form = new FormData();
  form.append('file', file, file.name);
  return request('/api/scans/upload', { method: 'POST', body: form });
}

export function getScan(id) {
  return request(`/api/scans/${encodeURIComponent(id)}`);
}
