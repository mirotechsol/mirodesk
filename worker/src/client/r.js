/* Service-call page: shrink photos in the browser before upload (max 1600px, JPEG ~70%). */
(function () {
  var input = document.getElementById('photo');
  var thumbs = document.getElementById('thumbs');
  var label = document.getElementById('phl');
  var form = document.getElementById('rf');
  var send = document.getElementById('sendb');
  if (!input || !form || !window.DataTransfer) return;
  var MAX = 3, SIDE = 1600, Q = 0.7;
  var busy = false;

  function shrink(file) {
    return new Promise(function (resolve) {
      if (!/^image\//.test(file.type)) return resolve(null);
      var url = URL.createObjectURL(file);
      var img = new Image();
      img.onload = function () {
        var w = img.naturalWidth, h = img.naturalHeight, k = Math.min(1, SIDE / Math.max(w, h));
        var c = document.createElement('canvas');
        c.width = Math.round(w * k); c.height = Math.round(h * k);
        c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
        URL.revokeObjectURL(url);
        c.toBlob(function (b) {
          resolve(b ? new File([b], 'photo.jpg', { type: 'image/jpeg' }) : file);
        }, 'image/jpeg', Q);
      };
      img.onerror = function () { URL.revokeObjectURL(url); resolve(file.size <= 1500000 ? file : null); };
      img.src = url;
    });
  }

  input.addEventListener('change', function () {
    var files = Array.prototype.slice.call(input.files || [], 0, MAX);
    if (!files.length) { thumbs.innerHTML = ''; label.textContent = 'צירוף צילום מסך או תמונה של התקלה'; return; }
    busy = true; send.disabled = true; label.textContent = 'מכין תמונות…';
    Promise.all(files.map(shrink)).then(function (out) {
      var dt = new DataTransfer();
      thumbs.innerHTML = '';
      out.forEach(function (f) {
        if (!f) return;
        dt.items.add(f);
        var im = document.createElement('img');
        im.alt = 'תמונה מצורפת';
        im.src = URL.createObjectURL(f);
        thumbs.appendChild(im);
      });
      input.files = dt.files;
      label.textContent = dt.files.length === 1 ? 'תמונה אחת צורפה · החלפה' : dt.files.length ? dt.files.length + ' תמונות צורפו · החלפה' : 'צירוף צילום מסך או תמונה של התקלה';
      busy = false; send.disabled = false;
    });
  });

  form.addEventListener('submit', function (e) {
    if (busy) { e.preventDefault(); return; }
    send.disabled = true; send.textContent = 'שולח…';
  });
})();
