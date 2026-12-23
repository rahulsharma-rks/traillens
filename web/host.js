/* Starts the analysis session in a background worker and watches it.
 *
 * The worker is built from code already in this page (a blob: URL), for two reasons:
 *  1. A blob worker inherits this page's Content-Security-Policy, so it cannot make network requests either.
 *     A worker loaded from its own .js file would NOT inherit the policy in the page's meta tag.
 *  2. It works when index.html is opened straight from disk, where file workers are blocked. */
(function () {
  "use strict";
  var QUIET_MS = 5000; // a custom rule that reports nothing for this long is stopped

  window.TrailLensHost = function (onMessage, onStall) {
    var worker = null,
      inline = null,
      url = null,
      timer = null,
      running = null,
      builtin = null;

    function receive(m) {
      if (m.t === "rulestart") running = m;
      else if (m.t === "ruledone") running = null;
      clearTimeout(timer);
      timer = null;
      if (running && worker) timer = setTimeout(stalled, QUIET_MS);
      onMessage(m);
    }

    function stalled() {
      var r = running;
      stop();
      start();
      onStall(r);
    }

    function stop() {
      clearTimeout(timer);
      running = null;
      if (worker) {
        worker.onmessage = null;
        worker.terminate();
        worker = null;
      }
      inline = null;
    }

    function start() {
      try {
        if (!url) {
          var src =
            '"use strict";\nvar TL = (' +
            window.TrailLens.factory +
            ")();\nvar s = (" +
            window.TrailLensSession +
            ")(TL, function (m) { self.postMessage(m); });\n" +
            "self.onmessage = function (e) { s.handle(e.data); };\n";
          url = URL.createObjectURL(new Blob([src], { type: "text/javascript" }));
        }
        worker = new Worker(url);
        worker.onmessage = function (e) {
          receive(e.data);
        };
        worker.onerror = function (e) {
          e.preventDefault();
          receive({
            t: "failed",
            op: "worker",
            message: e.message || "the background worker stopped",
          });
        };
      } catch (e) {
        // Very old or locked-down browser: do the same work in the page. Slower, and no time limit on rules.
        worker = null;
        inline = window.TrailLensSession(
          window.TrailLens,
          function (m) {
            setTimeout(receive, 0, m);
          },
          { inline: true },
        );
      }
      if (builtin) send({ op: "init", builtin: builtin });
    }

    function send(m) {
      if (m.op === "init") builtin = m.builtin;
      if (worker) worker.postMessage(m);
      else inline.handle(m);
    }
    start();
    return {
      send: send,
      hasTimeLimit: function () {
        return !!worker;
      },
      restart: function () {
        stop();
        start();
      },
    };
  };
})();
