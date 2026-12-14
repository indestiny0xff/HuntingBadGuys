'use strict';
/* Shown in a server window when the server cannot be reached. */
(function () {
  const params = new URLSearchParams(location.search);
  const url = params.get('url') || '';
  document.getElementById('url').textContent = url;
  document.getElementById('reason').textContent = params.get('reason') || '';
  const retry = document.getElementById('retry');
  // Only ever link back to an http(s) server address.
  if (/^https?:\/\//i.test(url)) retry.href = url + '/app';
  else retry.hidden = true;
})();
