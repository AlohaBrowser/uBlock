/*******************************************************************************

    uBlock Origin - a comprehensive, efficient content blocker
    Copyright (C) 2017-present Raymond Hill

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see {http://www.gnu.org/licenses/}.

    Home: https://github.com/gorhill/uBlock
*/

/******************************************************************************/

import {
    domainFromHostname,
    entityFromDomain,
    hostnameFromURI,
} from './uri-utils.js';

import { MRUCache } from './mrucache.js';
import { ScriptletFilteringEngine } from './scriptlet-filtering-core.js';

import logger from './logger.js';
import { onBroadcast } from './broadcast.js';
import { redirectEngine as reng } from './redirect-engine.js';
import { sessionFirewall } from './filtering-engines.js';
import µb from './background.js';

/******************************************************************************/

// One registerer per world (Aloha port): `world` 'MAIN' registers into the page's own world, which the native
// contentScripts.register maps to WKContentWorld.page; no world means uBO's isolated world.
// The native side keeps every registration and checks each one at every navigation report: keep only the hostnames
// used last (Map order = least recently used first). An evicted host registers again at its next load.
const MAX_REGISTERED_HOSTNAMES = 100;

class ContentScriptRegisterer {
    constructor(world) {
        this.world = world;
        this.hostnameToDetails = new Map();
    }
    register(hostname, code) {
        if ( browser.contentScripts === undefined ) { return false; }
        if ( hostname === '' ) { return false; }
        const details = this.hostnameToDetails.get(hostname);
        if ( details !== undefined ) {
            this.hostnameToDetails.delete(hostname);
            if ( code === details.code ) {
                this.hostnameToDetails.set(hostname, details);
                return details.handle instanceof Promise === false;
            }
            this.unregisterHandle(details.handle);
        }
        const options = {
            js: [ { code } ],
            allFrames: true,
            matches: [ `*://*.${hostname}/*` ],
            matchAboutBlank: true,
            runAt: 'document_start',
        };
        if ( this.world ) { options.world = this.world; }
        // A reset, an unregister or a newer registration can replace this entry before the native side answers:
        // the answer then must neither come back into the map nor stay registered.
        const entry = { handle: undefined, code };
        entry.handle = browser.contentScripts.register(options).then(handle => {
            if ( this.hostnameToDetails.get(hostname) !== entry ) {
                this.unregisterHandle(handle);
                return;
            }
            entry.handle = handle;
            return handle;
        }).catch(( ) => {
            if ( this.hostnameToDetails.get(hostname) === entry ) {
                this.hostnameToDetails.delete(hostname);
            }
        });
        this.hostnameToDetails.set(hostname, entry);
        while ( this.hostnameToDetails.size > MAX_REGISTERED_HOSTNAMES ) {
            this.unregister(this.hostnameToDetails.keys().next().value);
        }
        return false;
    }
    unregister(hostname) {
        if ( hostname === '' ) { return; }
        if ( this.hostnameToDetails.size === 0 ) { return; }
        const details = this.hostnameToDetails.get(hostname);
        if ( details === undefined ) { return; }
        this.hostnameToDetails.delete(hostname);
        this.unregisterHandle(details.handle);
    }
    flush(hostname) {
        if ( hostname === '' ) { return; }
        if ( hostname === '*' ) { return this.reset(); }
        for ( const hn of this.hostnameToDetails.keys() ) {
            if ( hn.endsWith(hostname) === false ) { continue; }
            const pos = hn.length - hostname.length;
            if ( pos !== 0 && hn.charCodeAt(pos-1) !== 0x2E /* . */ ) { continue; }
            this.unregister(hn);
        }
    }
    reset() {
        if ( this.hostnameToDetails.size === 0 ) { return; }
        for ( const details of this.hostnameToDetails.values() ) {
            this.unregisterHandle(details.handle);
        }
        this.hostnameToDetails.clear();
    }
    // The native side keeps every handle it hands out (with the code it registered) until the handle is disposed:
    // dispose it once its unregistration is done, not before, or the unregistration would find no handle.
    unregisterHandle(handle) {
        if ( handle instanceof Promise ) {
            handle.then(handle => this.unregisterHandle(handle));
            return;
        }
        if ( Boolean(handle) === false ) { return; }
        handle.unregister().then(( ) => {
            handle.dispose();
        }).catch(( ) => {
        });
    }
}

// Allowlist entries narrower than a host (an exact URL, `host/path*`, a `/regex/`) are decided per page, by
// µb.getNetFilteringSwitch, but a registration covers every page of its host. The registered code checks those
// entries itself, against the page's URL, before anything runs: an allowlisted page of a registered host gets
// no scriptlets, as it gets no injectNow. Plain-hostname entries need no check: an allowlisted host never
// reaches injectNow, so it is never registered. Adding an entry or replacing the list resets the registrations it
// affects; removing an entry leaves the old check in place until the host's next injectNow registers code checked
// against the new list (its executeScript covers that load).
const perPageAllowlistGuard = hostname => {
    const exact = [];
    const patterns = [];
    const collect = bucket => {
        if ( Array.isArray(bucket) === false ) { return; }
        for ( const directive of bucket ) {
            // Classified and transposed as ublock.js's matchDirective does.
            if ( directive.includes('/') === false ) { continue; }
            if ( directive.startsWith('/') === false && directive.includes('*') === false ) {
                exact.push(directive);
            } else if ( directive.startsWith('/') && directive.endsWith('/') ) {
                patterns.push(directive.slice(1, -1));
            } else {
                patterns.push(
                    directive.replace(/[-\/\\^$+?.()|[\]{}]/g, '\\$&').replace(/\*/g, '.*')
                );
            }
        }
    };
    let key = hostname;
    for (;;) {
        collect(µb.netWhitelist.get(key));
        const pos = key.indexOf('.');
        if ( pos === -1 ) { break; }
        key = key.slice(pos + 1);
    }
    collect(µb.netWhitelist.get('//'));
    if ( exact.length === 0 && patterns.length === 0 ) { return ''; }
    return [
        '(( ) => {',
        'let url = self.location.href;',
        'try { url = self.top.location.href; } catch { }',
        `if ( ${JSON.stringify(exact)}.includes(url) ) { return true; }`,
        `return ${JSON.stringify(patterns)}.some(re => {`,
        'try { return new RegExp(re).test(url); } catch { return false; }',
        '});',
        '})()',
    ].join('\n');
};

// The code to register for `hostname`: as is, or behind the per-page allowlist check.
const guardedForRegistration = (hostname, code) => {
    const guard = perPageAllowlistGuard(hostname);
    if ( guard === '' ) { return code; }
    return `if ( ${guard} === false ) {\n${code}\n}\n`;
};

const contentScriptRegisterer = new ContentScriptRegisterer();
const mainWorldScriptRegisterer = new ContentScriptRegisterer('MAIN');
const scriptRegisterers = [ contentScriptRegisterer, mainWorldScriptRegisterer ];

/******************************************************************************/

const mainWorldInjector = (( ) => {
    const parts = [
        '(',
        function(injector, details) {
            if ( typeof self.uBO_scriptletsInjected === 'string' ) { return; }
            const doc = document;
            if ( doc.location === null ) { return; }
            const hostname = doc.location.hostname;
            if ( hostname !== '' && details.hostname !== hostname ) { return; }
            injector(doc, details);
            return 0;
        }.toString(),
        ')(',
            vAPI.scriptletsInjector, ', ',
            'json-slot',
        ');',
    ];
    const jsonSlot = parts.indexOf('json-slot');
    return {
        assemble: function(hostname, details) {
            parts[jsonSlot] = JSON.stringify({
                hostname,
                scriptlets: details.mainWorld,
                filters: details.filters,
            });
            return parts.join('');
        },
    };
})();

const isolatedWorldInjector = (( ) => {
    const parts = [
        '(',
        function(details) {
            if ( self.uBO_isolatedScriptlets === 'done' ) { return; }
            const doc = document;
            if ( doc.location === null ) { return; }
            const hostname = doc.location.hostname;
            if ( hostname !== '' && details.hostname !== hostname ) { return; }
            const isolatedScriptlets = function(){};
            isolatedScriptlets();
            self.uBO_isolatedScriptlets = 'done';
            return 0;
        }.toString(),
        ')(',
            'json-slot',
        ');',
    ];
    const jsonSlot = parts.indexOf('json-slot');
    return {
        assemble(hostname, details) {
            parts[jsonSlot] = JSON.stringify({ hostname });
            const code = parts.join('');
            // Manually substitute noop function with scriptlet wrapper
            // function, so as to not suffer instances of special
            // replacement characters `$`,`\` when using String.replace()
            // with scriptlet code.
            const match = /function\(\)\{\}/.exec(code);
            return code.slice(0, match.index) +
                details.isolatedWorld +
                code.slice(match.index + match[0].length);
        },
    };
})();

const onScriptletMessageInjector = (( ) => {
    const parts = [
        '(',
        function(name) {
            if ( self.uBO_bcSecret ) { return; }
            try {
                const bcSecret = new self.BroadcastChannel(name);
                bcSecret.onmessage = ev => {
                    const msg = ev.data;
                    switch ( typeof msg ) {
                    case 'string':
                        if ( msg !== 'areyouready?' ) { break; }
                        bcSecret.postMessage('iamready!');
                        break;
                    case 'object':
                        if ( self.vAPI && self.vAPI.messaging ) {
                            self.vAPI.messaging.send('contentscript', msg);
                        } else {
                            console.log(`[uBO][${msg.type}]${msg.text}`);
                        }
                        break;
                    }
                };
                bcSecret.postMessage('iamready!');
                self.uBO_bcSecret = bcSecret;
            } catch(_) {
            }
        }.toString(),
        ')(',
            'bcSecret-slot',
        ');',
    ];
    const bcSecretSlot = parts.indexOf('bcSecret-slot');
    return {
        assemble(details) {
            parts[bcSecretSlot] = JSON.stringify(details.bcSecret);
            return parts.join('\n');
        },
    };
})();

/******************************************************************************/

export class ScriptletFilteringEngineEx extends ScriptletFilteringEngine {
    constructor() {
        super();
        this.warOrigin = vAPI.getURL('/web_accessible_resources');
        this.warSecret = undefined;
        this.scriptletCache = new MRUCache(32);
        this.isDevBuild = undefined;
        this.logLevel = 1;
        this.bc = onBroadcast(msg => {
            switch ( msg.what ) {
            case 'filteringBehaviorChanged': {
                const direction = msg.direction || 0;
                if ( direction > 0 ) { return; }
                if ( direction >= 0 && msg.hostname ) {
                    for ( const registerer of scriptRegisterers ) {
                        registerer.flush(msg.hostname);
                    }
                    return;
                }
                for ( const registerer of scriptRegisterers ) {
                    registerer.reset();
                }
                break;
            }
            case 'hiddenSettingsChanged':
                this.isDevBuild = undefined;
                /* fall through */
            case 'loggerEnabled':
            case 'loggerDisabled':
                this.clearCache();
                break;
            case 'loggerLevelChanged':
                this.logLevel = msg.level;
                vAPI.tabs.query({
                    discarded: false,
                    url: [ 'http://*/*', 'https://*/*' ],
                }).then(tabs => {
                    for ( const tab of tabs ) {
                        const { status } = tab;
                        if ( status !== 'loading' && status !== 'complete' ) { continue; }
                        vAPI.tabs.executeScript(tab.id, {
                            allFrames: true,
                            file: `/js/scriptlets/scriptlet-loglevel-${this.logLevel}.js`,
                            matchAboutBlank: true,
                        });
                    }
                });
                this.clearCache();
                break;
            }
        });
    }

    reset() {
        super.reset();
        this.warSecret = vAPI.warSecret.long(this.warSecret);
        this.clearCache();
    }

    freeze() {
        super.freeze();
        this.warSecret = vAPI.warSecret.long(this.warSecret);
        this.clearCache();
    }

    clearCache() {
        this.scriptletCache.reset();
        for ( const registerer of scriptRegisterers ) {
            registerer.reset();
        }
    }

    retrieve(request) {
        const { hostname } = request;

        // https://github.com/gorhill/uBlock/issues/2835
        // Do not inject scriptlets if the site is under an `allow` rule.
        if ( µb.userSettings.advancedUserEnabled ) {
            if ( sessionFirewall.evaluateCellZY(hostname, hostname, '*') === 2 ) {
                return;
            }
        }

        if ( this.scriptletCache.resetTime < reng.modifyTime ) {
            this.clearCache();
        }

        let scriptletDetails = this.scriptletCache.lookup(hostname);
        if ( scriptletDetails !== undefined ) {
            return scriptletDetails || undefined;
        }

        if ( this.isDevBuild === undefined ) {
            this.isDevBuild = vAPI.webextFlavor.soup.has('devbuild') ||
                µb.hiddenSettings.filterAuthorMode;
        }

        if ( this.warSecret === undefined ) {
            this.warSecret = vAPI.warSecret.long();
        }

        const bcSecret = vAPI.generateSecret(3);

        const options = {
            scriptletGlobals: {
                warOrigin: this.warOrigin,
                warSecret: this.warSecret,
            },
            debug: this.isDevBuild,
            debugScriptlets: µb.hiddenSettings.debugScriptlets,
        };
        if ( logger.enabled ) {
            options.scriptletGlobals.bcSecret = bcSecret;
            options.scriptletGlobals.logLevel = this.logLevel;
        }

        scriptletDetails = super.retrieve(request, options);

        if ( scriptletDetails === undefined ) {
            if ( request.nocache !== true ) {
                this.scriptletCache.add(hostname, null);
            }
            return;
        }

        // Keep the main-world and isolated-world payloads SEPARATE so the native
        // bridge can inject each into the correct WKContentWorld: main-world
        // scriptlets (e.g. anti-adblock defusers that patch page globals such as
        // `set page_params.holiday_promo true`) MUST run in the page's main world,
        // isolated scriptlets in the extension world. Injecting both in the
        // extension world (the previous behaviour) made main-world scriptlets set
        // their globals in the wrong realm, so a site's own anti-adblock code never
        // saw them. (Aloha port.)
        const mainWorldCode = scriptletDetails.mainWorld
            ? mainWorldInjector.assemble(hostname, scriptletDetails)
            : '';
        const isolatedWorldCode = scriptletDetails.isolatedWorld
            ? isolatedWorldInjector.assemble(hostname, scriptletDetails)
            : '';
        const contentScript = [];
        if ( mainWorldCode ) { contentScript.push(mainWorldCode); }
        if ( isolatedWorldCode ) { contentScript.push(isolatedWorldCode); }

        const cachedScriptletDetails = {
            bcSecret,
            code: contentScript.join('\n\n'),
            mainWorldCode,
            isolatedWorldCode,
            filters: scriptletDetails.filters,
        };

        if ( request.nocache !== true ) {
            this.scriptletCache.add(hostname, cachedScriptletDetails);
        }

        return cachedScriptletDetails;
    }

    injectNow(details) {
        if ( typeof details.frameId !== 'number' ) { return; }

        const hostname = hostnameFromURI(details.url);
        const domain = domainFromHostname(hostname);

        const scriptletDetails = this.retrieve({
            tabId: details.tabId,
            frameId: details.frameId,
            url: details.url,
            hostname,
            domain,
            entity: entityFromDomain(domain),
        });
        if ( scriptletDetails === undefined ) {
            for ( const registerer of scriptRegisterers ) {
                registerer.unregister(hostname);
            }
            return;
        }
        if ( Boolean(scriptletDetails.code) === false ) {
            return scriptletDetails;
        }

        let mainWorldCode = scriptletDetails.mainWorldCode || '';
        let isolatedWorldCode = scriptletDetails.isolatedWorldCode || '';
        // Logger + debugger helpers ride along with the isolated-world payload.
        if ( logger.enabled ) {
            isolatedWorldCode = onScriptletMessageInjector.assemble(scriptletDetails) +
                '\n\n' + isolatedWorldCode;
        }
        if ( µb.hiddenSettings.debugScriptletInjector ) {
            if ( mainWorldCode ) { mainWorldCode = 'debugger\n\n' + mainWorldCode; }
            isolatedWorldCode = 'debugger\n\n' + isolatedWorldCode;
        }

        // Declarative registration first (Aloha port): browser.contentScripts.register
        // becomes a WKUserScript at document start, main-world code in the page's own
        // world. uBO hears of a navigation while it is still provisional, so the
        // registration usually lands before the document exists and the injector runs
        // at document start instead of ~0.6 s into the load. The main-world injector
        // (vAPI.scriptletsInjector) still hands the scriptlets to the page as a blob:
        // <script>: they run once that script is fetched, which a page CSP without
        // `blob:` in script-src can still refuse, and an inline <head> script in the
        // first chunk can still run before them. A defuser that waits for its target
        // (`ra onerror ... quitAfter`) is in place long before the target exists.
        // The explicit executeScript below stays for the loads the registration
        // misses (a document that already exists, a host's first load when the
        // registration comes late). Duplicate execution is prevented in-page by the
        // `uBO_scriptletsInjected` / `uBO_isolatedScriptlets` guards in each injector,
        // so the registered code carries the same logger and debugger prefixes.
        // Main-world scriptlets → page main world (`world: 'MAIN'`, honoured by the
        // native bridge); isolated → extension world.
        if ( mainWorldCode ) {
            mainWorldScriptRegisterer.register(hostname, guardedForRegistration(hostname, mainWorldCode));
        } else {
            mainWorldScriptRegisterer.unregister(hostname);
        }
        if ( isolatedWorldCode ) {
            contentScriptRegisterer.register(hostname, guardedForRegistration(hostname, isolatedWorldCode));
        } else {
            contentScriptRegisterer.unregister(hostname);
        }
        if ( mainWorldCode ) {
            vAPI.tabs.executeScript(details.tabId, {
                code: mainWorldCode,
                frameId: details.frameId,
                matchAboutBlank: true,
                runAt: 'document_start',
                world: 'MAIN',
            });
        }
        if ( isolatedWorldCode ) {
            vAPI.tabs.executeScript(details.tabId, {
                code: isolatedWorldCode,
                frameId: details.frameId,
                matchAboutBlank: true,
                runAt: 'document_start',
            });
        }
        return scriptletDetails;
    }

    toLogger(request, details) {
        if ( details === undefined ) { return; }
        if ( logger.enabled !== true ) { return; }
        if ( typeof details.filters !== 'string' ) { return; }
        const fctxt = µb.filteringContext
            .duplicate()
            .fromTabId(request.tabId)
            .setRealm('extended')
            .setType('scriptlet')
            .setURL(request.url)
            .setDocOriginFromURL(request.url);
        for ( const raw of details.filters.split('\n') ) {
            fctxt.setFilter({ source: 'extended', raw }).toLogger();
        }
    }
}

/******************************************************************************/

const scriptletFilteringEngine = new ScriptletFilteringEngineEx();

export default scriptletFilteringEngine;

/******************************************************************************/
