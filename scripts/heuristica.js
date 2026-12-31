(function(raiz, fabrica){
  'use strict';
  const api = Object.freeze(fabrica());
  if(typeof module === 'object' && module.exports) module.exports = api;
  else raiz.APR_HEURISTICA = api;
})(typeof self !== 'undefined' ? self : this, function(){
  'use strict';
  const TLD_ALTO = ['tk','ml','ga','cf','gq','zip','mov','top','xyz','icu','cyou','sbs','cfd','rest','buzz','monster','quest','gdn','loan','click','bid','men','win','party','science','accountant','download','review','wang','surf','mom','lol','xin','bond','qpon','lat','hair','homes'];
  const TLD_MEDIO = ['work','link','cam','fit','support','fun','live','stream','cc','rocks','online','site','store','shop','vip','info','one','help','today','world','ink','forum'];
  const SHORTENERS = ['c.gle','goo.su','3.ly','bli.nk','bl.ink','cutit.org','fox.ly','gg.gg','git.io','han.gl','hoy.kr','kurzelinks.de','kutt.it','lstu.fr','oe.cd','rip.to','s2r.co','san.aq','soo.gd','spoo.me','t2mio.com','tinu.be','urlr.me','vo.la','bitly.kr','linksplit.io',
    'bit.ly','tinyurl.com','t.co','goo.gl','ow.ly','is.gd','v.gd','buff.ly','cutt.ly','rebrand.ly','shorte.st','tiny.cc',
    'n9.cl','acortar.link','t.ly','rb.gy','shorturl.at','s.id','lnkd.in','da.gd','qrco.de','bit.do','cut.do','me2.do','vgd.vg','tr.ee','urlz.fr','qr.link','qr.codes','qr.fm','me-qr.com','ead.me','bitly.cx','linkify.ru','urlto.me'];
  const SUSPICIOUS_WORDS = ['login','secure','verify','verificacion','verificar','confirmar','cuenta','account','update','actualizar','bloqueado','bloqueada','suspendida','password','clave','recuperar','soporte','banco','seguridad','premio','reembolso',
    'verified','validate','cancelar','cancelacion','debito','tarjeta','desbloquear','desbloqueo','reactivar','validar','validacion','token','pago','cobro','transferencia'];
  const BRANDS = [
    {nombre:'Banco BHD', claves:['bhdleon','bhd'], comun:['bhd'], oficiales:['bhd.com.do','bhdleon.com.do','mapfrebhd.com.do']},
    {nombre:'Banco Popular', claves:['bancopopular','popularenlinea','popular'], comun:['popular'], oficiales:['popularenlinea.com','bpd.com.do','bancopopular.com.do','afppopular.com.do','popular.com','bancopopular.com','bancopopular.com.co','bancopopular.fi.cr']},
    {nombre:'Banreservas', claves:['banreservas','banreserva'], oficiales:['banreservas.com','banreservas.com.do']},
    {nombre:'Scotiabank', claves:['scotiabank','scotia'], comun:['scotia'], oficiales:['scotiabank.com.do','scotiabank.com','scotiabank.com.mx','scotiabank.com.pe','scotiabank.com.co','scotiabankchile.cl','scotiabank.cl','scotiabank.com.uy','scotiabankcolpatria.com']},
    {nombre:'APAP', claves:['apap'], comun:['apap'], oficiales:['apap.com.do']},
    {nombre:'Banco Santa Cruz', claves:['bancosantacruz'], oficiales:['bsc.com.do']},
    {nombre:'Banco Promerica', claves:['promerica'], oficiales:['promerica.com.do'], confianza:/(^|\.)(banco)?promerica\.(com|fi\.cr|com\.(gt|sv|ni|hn|ec|pa))$/},
    {nombre:'Claro', claves:['claro'], comun:['claro'], oficiales:['claro.com.do','claro.com'], confianza:/(^|\.)claro\.(com\.(ar|br|co|pe|ec|gt|hn|ni|sv|py|uy|pr)|cr|cl)$/},
    {nombre:'Altice', claves:['altice'], comun:['altice'], oficiales:['altice.com.do','altice.com','altice.net','altice.pt']},
    {nombre:'Edesur', claves:['edesur'], oficiales:['edesur.com.do','edesur.com.ar']},
    {nombre:'Edenorte', claves:['edenorte'], oficiales:['edenorte.com.do']},
    {nombre:'Edeeste', claves:['edeeste'], oficiales:['edeeste.com.do']},
    {nombre:'DGII', claves:['dgii'], comun:['dgii'], oficiales:['dgii.gov.do']},
    {nombre:'PayPal', claves:['paypal'], oficiales:['paypal.com','paypal.me','paypalobjects.com','paypal-community.com']},
    {nombre:'Google', claves:['google','gmail'], comun:['gmail'], oficiales:['google.com','gmail.com','googleapis.com','withgoogle.com','google.org','googleblog.com','google.github.io'],
      confianza:/(^|\.)google\.(com?\.[a-z]{2}|ad|ae|al|am|as|at|az|ba|be|bg|bs|bt|ca|cat|cd|ch|cl|cm|cv|cz|de|dj|dk|dm|dz|ee|es|fi|fr|gg|gr|hn|hr|ht|hu|ie|im|iq|is|it|je|jo|kg|kz|la|li|lk|lt|lu|lv|md|me|mk|mn|mu|mv|mw|ne|nl|no|pl|ps|pt|ro|rs|ru|rw|sc|se|sh|si|sk|sm|sn|sr|tg|tl|tm|tn|to|tt|vu|ws)$/},
    {nombre:'Microsoft', claves:['microsoft','outlook','office365'], comun:['outlook'], oficiales:['microsoft.com','outlook.com','office.com','live.com','microsoftonline.com','office365.com','microsoft365.com','microsoftstore.com','microsoft.github.io','mcas.ms','mcas-gov.ms']},
    {nombre:'Apple', claves:['apple','icloud'], comun:['apple'], oficiales:['apple.com','icloud.com','apple.com.cn']},
    {nombre:'Amazon', claves:['amazon'], comun:['amazon'], oficiales:['amazon.com','amazonaws.com','amazonpay.com','amazon.jobs','amazon.work','amazon.dev','amazonlogistics.eu'],
      confianza:/(^|\.)amazon\.(co\.(uk|jp|za)|com\.(mx|br|au|tr|be)|es|de|fr|it|ca|in|nl|se|pl|sg|ae|sa|eg|ie|cn)$/},
    {nombre:'Netflix', claves:['netflix'], oficiales:['netflix.com','netflix.net','netflix.github.io','netflixtechblog.com']},
    {nombre:'Instagram', claves:['instagram'], oficiales:['instagram.com']},
    {nombre:'WhatsApp', claves:['whatsapp'], oficiales:['whatsapp.com','whatsapp.net']},
    {nombre:'Facebook', claves:['facebook'], oficiales:['facebook.com','facebook.net','facebook.github.io']},
    {nombre:'Mercado Libre', claves:['mercadolibre','mercadopago'], oficiales:['mercadolibre.com','mercadopago.com','mercadolibre.com.do','mercadolivre.com'],
      confianza:/(^|\.)(mercadolibre\.(cl|co\.cr|com\.(ar|mx|co|pe|uy|ec|ve|bo|py|gt|hn|ni|pa|sv))|mercadopago\.(cl|com\.(ar|mx|br|co|pe|uy|ec))|mercadolivre\.com\.br)$/},
    {nombre:'DHL', claves:['dhl'], comun:['dhl'], oficiales:['dhl.com','dhl.com.do','dhl.de','dhl.es','dhl.fr','dhl.it','dhl.nl','dhlecommerce.nl']},
    {nombre:'FedEx', claves:['fedex'], comun:['fedex'], oficiales:['fedex.com']},
    {nombre:'Binance', claves:['binance'], oficiales:['binance.com','binance.us','binance.org','binance.bh']},
    {nombre:'Coinbase', claves:['coinbase'], oficiales:['coinbase.com']},
    {nombre:'BBVA', claves:['bbva'], comun:['bbva'], oficiales:['bbva.com','bbva.es','bbva.mx','bbva.pe','bbva.com.co','bbva.com.ar','bbva.com.uy']},
    {nombre:'Santander', claves:['santander'], comun:['santander'], oficiales:['santander.com','santander.es','bancosantander.es','santander.com.mx','santander.com.br','santander.cl','santander.com.uy','santander.com.ar','santander.co.uk','santander.com.co','santander.com.pe','santander.pl','santander.pt']},
    {nombre:'Citibank', claves:['citibank'], oficiales:['citibank.com','citi.com']},
    {nombre:'Steam', claves:['steampowered','steamcommunity'], oficiales:['steampowered.com','steamcommunity.com']},
    {nombre:'Temu', claves:['temu'], comun:['temu'], oficiales:['temu.com']},
    {nombre:'Shein', claves:['shein'], comun:['shein'], oficiales:['shein.com'], confianza:/(^|\.)shein\.(co\.uk|com\.(mx|br|co))$/},
    {nombre:'AliExpress', claves:['aliexpress'], oficiales:['aliexpress.com','aliexpress.ru','aliexpress.us']},
    {nombre:'Roblox', claves:['roblox'], oficiales:['roblox.com','rbxcdn.com','robloxlabs.com']},
    {nombre:'Booking.com', claves:['bookingcom'], oficiales:['booking.com','bstatic.com','booking.cn']},
    {nombre:'MetaMask', claves:['metamask'], oficiales:['metamask.io']},
    {nombre:'Trezor', claves:['trezor'], oficiales:['trezor.io']},
    {nombre:'Ledger', claves:['ledger'], comun:['ledger'], oficiales:['ledger.com']},
    {nombre:'Trust Wallet', claves:['trustwallet'], oficiales:['trustwallet.com']},
    {nombre:'KuCoin', claves:['kucoin'], comun:['kucoin'], oficiales:['kucoin.com']},
    {nombre:'Telegram', claves:['telegram'], comun:['telegram'], oficiales:['telegram.org','telegram.com','telegram.me','telegram.dog']},
    {nombre:'DocuSign', claves:['docusign'], oficiales:['docusign.com','docusign.net']},
    {nombre:'ChatGPT', tema:true, claves:['chatgpt','openai'], oficiales:['chatgpt.com','openai.com','chatgpt.site']},
    {nombre:'Claude', tema:true, claves:['anthropic','claude'], comun:['claude'], oficiales:['claude.ai','anthropic.com','claude.com']}
  ];
  const TLD_DE_MARCA = {google:'Google', youtube:'Google', gmail:'Google', chrome:'Google', android:'Google', microsoft:'Microsoft', azure:'Microsoft', office:'Microsoft',
    windows:'Microsoft', bing:'Microsoft', xbox:'Microsoft', amazon:'Amazon', aws:'Amazon', prime:'Amazon', apple:'Apple', netflix:'Netflix', dhl:'DHL', fedex:'FedEx', bbva:'BBVA',
    santander:'Santander', visa:'Visa', citi:'Citibank'};
  const esOficialDe = (b, host) => TLD_DE_MARCA[host.split('.').pop()] === b.nombre || b.oficiales.some(o => host === o || host.endsWith('.' + o)) || !!(b.confianza && b.confianza.test(host));
  const TRUSTED_DOMAINS = [
    'google.com', 'youtube.com', 'youtu.be', 'gmail.com', 'googleapis.com', 'gstatic.com', 'goo.gle', 'g.co', 'withgoogle.com',
    'googlevideo.com', 'ytimg.com', 'google-analytics.com', 'googletagmanager.com', 'doubleclick.net', 'android.com', 'chrome.com',
    'microsoft.com', 'microsoftonline.com', 'office.com', 'office.net', 'office365.com', 'microsoft365.com', 'live.com', 'outlook.com',
    'sharepoint.com', 'onedrive.com', 'azure.com', 'windows.com', 'windowsupdate.com', 'bing.com', 'msn.com', 'skype.com', 'xbox.com',
    'visualstudio.com', 'aka.ms', 'mcas.ms', 'mcas-gov.ms', 'myshn.net', 'cloud.sap', 'instructure.com', 'sway.cloud.microsoft',
    'apple.com', 'icloud.com',
    'facebook.com', 'facebook.net', 'fbcdn.net', 'fb.com', 'fb.me', 'messenger.com', 'instagram.com', 'cdninstagram.com', 'threads.net',
    'whatsapp.com', 'whatsapp.net', 'wa.me', 'meta.com',
    'amazon.com', 'primevideo.com',
    'cloudflare.com', 'godaddy.com', 'digitalocean.com', 'akamai.com', 'oracle.com', 'ibm.com', 'supabase.com', 'vercel.com', 'netlify.com',
    'github.com', 'gitlab.com', 'bitbucket.org', 'docker.com', 'npmjs.com', 'nodejs.org', 'pypi.org', 'python.org', 'stackoverflow.com',
    'jquery.com', 'bootstrapcdn.com', 'mozilla.org', 'mozilla.net', 'wordpress.org', 'ubuntu.com', 'debian.org', 'letsencrypt.org',
    'dropbox.com', 'box.com', 'slack.com', 'zoom.us', 'webex.com', 'notion.so', 'trello.com', 'asana.com', 'monday.com', 'atlassian.com',
    'salesforce.com', 'linkedin.com', 'adobe.com', 'docusign.com', 'docusign.net', 'canva.com', 'figma.com', 'openai.com', 'chatgpt.com', 'anthropic.com', 'claude.ai',
    'paypal.com', 'stripe.com', 'visa.com', 'mastercard.com', 'americanexpress.com', 'wise.com', 'westernunion.com', 'moneygram.com',
    'remitly.com', 'xoom.com', 'scotiabank.com', 'popular.com', 'citi.com', 'citibank.com', 'chase.com', 'bankofamerica.com', 'wellsfargo.com', 'capitalone.com',
    'bbva.com', 'bbva.es', 'bbva.mx', 'santander.com', 'santander.es', 'bancosantander.es', 'binance.com', 'coinbase.com',
    'mercadolibre.com', 'mercadolibre.com.do', 'mercadopago.com', 'ebay.com', 'aliexpress.com', 'alibaba.com', 'temu.com', 'shein.com', 'walmart.com',
    'dhl.com', 'dhl.de', 'fedex.com', 'ups.com', 'usps.com', 'airbnb.com', 'booking.com', 'expedia.com', 'uber.com',
    'x.com', 'twitter.com', 'tiktok.com', 'pinterest.com', 'reddit.com', 'twitch.tv', 'snapchat.com', 'telegram.org', 'netflix.com', 'spotify.com',
    'disneyplus.com', 'wikipedia.org', 'wikimedia.org', 'bbc.com', 'bbc.co.uk', 'cnn.com', 'nytimes.com', 'elpais.com', 'reuters.com', 'apnews.com',
    'univision.com', 'telemundo.com', 'infobae.com', 'who.int', 'un.org', 'paho.org', 'worldbank.org', 'iadb.org', 'oas.org', 'europa.eu',
    'vk.com', 'vk.ru', 'mail.ru', 'yandex.ru', 'baidu.com', 'qq.com', 'naver.com', 'daum.net', 'suning.com',
    'gob.do', 'gov.do', 'mil.do', 'edu.do',
    'bhd.com.do', 'bhdleon.com.do', 'popularenlinea.com', 'bpd.com.do', 'banreservas.com', 'banreservas.com.do',
    'scotiabank.com.do', 'apap.com.do', 'claro.com.do', 'altice.com.do', 'edesur.com.do', 'edenorte.com.do', 'edeeste.com.do', 'viva.com.do',
    'bsc.com.do', 'promerica.com.do', 'banesco.com.do', 'blh.com.do', 'bancoademi.com.do', 'lafise.com', 'qik.do', 'cardnet.com.do', 'azul.com.do',
    'afpcrecer.com.do', 'humano.com.do', 'segurosreservas.com', 'universal.com.do', 'listindiario.com', 'diariolibre.com',
    'antiphishingrd.org', 'gradatech.com'
  ];
  const DR_OFFICIAL = ['gob.do','gov.do','mil.do','edu.do','bhd.com.do','bhdleon.com.do','popularenlinea.com','bpd.com.do','banreservas.com','banreservas.com.do','scotiabank.com.do','apap.com.do','claro.com.do','altice.com.do','edesur.com.do','edenorte.com.do','edeeste.com.do','viva.com.do',
    'bsc.com.do','promerica.com.do','banesco.com.do','blh.com.do','bancoademi.com.do','qik.do','cardnet.com.do','azul.com.do','afpcrecer.com.do','humano.com.do','segurosreservas.com','universal.com.do'];
  const DNS_DINAMICO = `
    001www.com 16-b.it 1cooldns.com 2288.org 25u.com 2bd.net 2mydns.net 2waky.com 3-a.net 32-b.it 3utilities.com 4cloud.click 4dq.com 4pu.com 64-b.it 6600.org 7766.org
    8800.org 8866.org 9966.org access.ly acmetoy.com almostmy.com americanunfinished.com as19557.net at-band-camp.net ath.cx authorizeddns.net authorizeddns.org
    authorizeddns.us b0tnet.com barrel-of-knowledge.info barrell-of-knowledge.info better-than.tv bigmoney.biz blogdns.com blogdns.net blogdns.org blogsite.org
    blogsyte.com boldlygoingnowhere.org bounceme.net brasilia.me broke-it.net bumbleshrimp.com buyshouses.net cable-modem.org camdvr.org casacam.net cechire.com
    changeip.biz changeip.co changeip.net changeip.org changeip.us ciscofreak.com cleansite.biz cleansite.info cleansite.us collegefan.org couchpotatofries.org
    damnserver.com ddns.cam ddns.info ddns.me ddns.mobi ddns.ms ddns.us ddnsfree.com ddnsgeek.com ddnsguru.com dhcp.biz ditchyourip.com dns-dns.com dns-report.com
    dns-stuff.com dns.army dns.navy dns04.com dns05.com dns1.us dns2.us dnsalias.com dnsalias.net dnsalias.org dnsdojo.com dnsdojo.net dnsdojo.org dnsdyn.net dnset.com
    dnsfailover.net dnsfor.me dnsget.org dnsiskinky.com dnsking.ch dnslive.net dnsrd.com dnsup.net does-it.net doesntexist.com doesntexist.org dontexist.com dontexist.net
    dontexist.org doomdns.com doomdns.org dsmtp.biz dsmtp.com dtdns.org dubya.biz dubya.info dubya.net dubya.us duia.eu duia.ro duia.us dumb1.com dvrcam.info dvrdns.org
    dyn-o-saur.com dynalias.com dynalias.net dynalias.org dynamic-dns.net dynamicdns.biz dynathome.net dyndns-at-home.com dyndns-at-work.com dyndns-blog.com
    dyndns-free.com dyndns-home.com dyndns-ip.com dyndns-mail.com dyndns-office.com dyndns-pics.com dyndns-remote.com dyndns-server.com dyndns-web.com dyndns-wiki.com
    dyndns-work.com dyndns.biz dyndns.info dyndns.org dyndns.tv dyndns.ws dynip.org dynns.com dynserv.org dynssl.com dynuddns.com dynuddns.net eating-organic.net
    eatuo.com edns.biz endofinternet.net endofinternet.org endoftheinternet.org esmtp.biz est-a-la-maison.com est-a-la-masion.com est-le-patron.com est-mon-blogueur.com
    ezgateway.net ezua.com fantasyleague.cc faqserv.com fartit.com flashhub.net for-better.biz for-more.biz for-our.info for-some.biz for-the.biz forgot.her.name
    forgot.his.name forumz.info freeddns.com freeddns.me freeddns.org freeddns.tokyo freeddns.uk freeddns.us freedynamicdns.net freedynamicdns.org freetcp.com freewww.biz
    freewww.info from-ak.com from-al.com from-ar.com from-az.net from-ca.com from-co.net from-ct.com from-dc.com from-de.com from-fl.com from-ga.com from-hi.com
    from-ia.com from-id.com from-il.com from-in.com from-ks.com from-ky.com from-la.net from-ma.com from-md.com from-me.org from-mi.com from-mn.com from-mo.com
    from-ms.com from-mt.com from-nc.com from-nd.com from-ne.com from-nh.com from-nj.com from-nm.com from-nv.com from-ny.net from-oh.com from-ok.com from-or.com
    from-pa.com from-pr.com from-ri.com from-sc.com from-sd.com from-tn.com from-tx.com from-ut.com from-va.com from-vt.com from-wa.com from-wi.com from-wv.com
    from-wy.com ftp1.biz ftpaccess.cc ftpserver.biz fuettertdasnetz.de game-host.org game-server.cc geekgalaxy.com getmyip.com gets-it.net gettrials.com giize.com
    go.dyndns.org golffan.us got-game.org gotdns.com gotdns.org gr8domain.biz gr8name.biz groks-the.info groks-this.info gslb.biz gslb.eu gslb.info gslb.us gslb.ws
    ham-radio-op.net health-carereform.com here-for-more.info hicam.net hobby-site.com hobby-site.org home.dyndns.org homedns.org homeftp.net homeftp.org homeip.net
    homelinux.com homelinux.net homelinux.org homesecuritymac.com homesecuritypc.com homeunix.com homeunix.net homeunix.org homingbeacon.net hopto.me hosthampster.com
    https443.net https443.org iamallama.com ikwb.com ilovecollege.info in-the-band.net instanthq.com iownyour.biz iownyour.org is-a-anarchist.com is-a-blogger.com
    is-a-bookkeeper.com is-a-bruinsfan.org is-a-bulls-fan.com is-a-candidate.org is-a-caterer.com is-a-celticsfan.org is-a-chef.com is-a-chef.net is-a-chef.org
    is-a-conservative.com is-a-cpa.com is-a-cubicle-slave.com is-a-democrat.com is-a-designer.com is-a-doctor.com is-a-financialadvisor.com is-a-geek.com is-a-geek.net
    is-a-geek.org is-a-green.com is-a-guru.com is-a-hard-worker.com is-a-hunter.com is-a-knight.org is-a-landscaper.com is-a-lawyer.com is-a-liberal.com
    is-a-libertarian.com is-a-linux-user.org is-a-llama.com is-a-musician.com is-a-nascarfan.com is-a-nurse.com is-a-painter.com is-a-patsfan.org is-a-personaltrainer.com
    is-a-photographer.com is-a-player.com is-a-republican.com is-a-rockstar.com is-a-socialist.com is-a-soxfan.org is-a-student.com is-a-teacher.com is-a-techie.com
    is-a-therapist.com is-an-accountant.com is-an-actor.com is-an-actress.com is-an-anarchist.com is-an-artist.com is-an-engineer.com is-an-entertainer.com is-by.us
    is-certified.com is-found.org is-gone.com is-into-anime.com is-into-cars.com is-into-cartoons.com is-into-games.com is-leet.com is-lost.org is-not-certified.com
    is-saved.org is-slick.com is-uberleet.com is-very-bad.org is-very-evil.org is-very-good.org is-very-nice.org is-very-sweet.org is-with-theband.com isa-geek.com
    isa-geek.net isa-geek.org isa-hockeynut.com isasecret.com issmarterthanyou.com isteingeek.de istmein.de itemdb.com itsaol.com jetos.com jkub.com jo3.org
    jungleheart.com justdied.com kicks-ass.net kicks-ass.org knowsitall.info land-4-sale.us lebtimnetz.de leitungsen.de lflink.com lflinkup.com lflinkup.net lflinkup.org
    likes-pie.com likescandy.com line.pm loginto.me longmusic.com loseyourip.com mefound.com merseine.com merseine.org mine.nu misconfused.org misecure.com mlbfan.org
    mmafan.biz moneyhome.biz mrbasic.com mrbonus.com mrface.com mrslove.com my03.com myactivedirectory.com mydad.info myddns.biz myddns.com myddns.me mydissent.net
    myeffect.net myftp.info myftp.org myiphost.com mylftv.com mymediapc.net mymom.info mynetav.com mynetav.net mynetav.org mynumber.org mypets.ws myphotos.cc mypi.co
    mypicture.info mypop3.net mypop3.org mypsx.net mysecondarydns.com mysecuritycamera.com mysecuritycamera.net mysecuritycamera.org mysynology.net mytunnel.org myvnc.com
    mywww.biz myz.info neat-url.com net-freaks.com nflfan.org nhlfan.net ninth.biz now-dns.net now-dns.org nowddns.com ns01.biz ns01.info ns01.us ns02.biz ns02.info
    ns02.us ns1.name ns2.name ns3.name ntdll.top ocry.com office-on-the.net on-the-web.tv onedumb.com onmypc.biz onmypc.info onmypc.net onmypc.org onmypc.us onthewifi.com
    ooguy.com opik.net organiccrap.com otzo.com ourhobby.com ownip.net pgafan.net podzone.net podzone.org point2this.com pointto.us port25.biz
    privatizehealthinsurance.net proxydns.com qhigh.com qpoe.com quicksytes.com read-books.org readmyblog.org rebatesrule.net redirectme.net remotecam.nu remotewire.net
    roxa.org run.place saves-the-whales.com scrapper-site.net scrapping.cc securitytactics.com selfip.biz selfip.com selfip.info selfip.net selfip.org sells-for-less.com
    sells-for-u.com sells-it.net sellsyourhome.org sendsmtp.com servebbs.com servebbs.net servebbs.org servebeer.com serveblog.net servecounterstrike.com
    serveexchange.com serveftp.com serveftp.net serveftp.org servegame.com servegame.org servehalflife.com servehumour.com serveirc.com serveminecraft.net servemp3.com
    servep2p.com servepics.com servequake.com servesarcasm.com serveuser.com serveusers.com sexidude.com sexxxy.biz shacknet.biz shacknet.us shaqnet.nu simple-url.com
    sixth.biz soundcast.me space-to-rent.com squirly.info ssmailer.com stuff-4-sale.org stuff-4-sale.us stufftoread.com tcp4.me teaches-yoga.com tftpd.net theworkpc.com
    thruhere.net toh.info toshibanetcam.com toythieves.com traeumtgerade.de trickip.net trickip.org ufcfan.org unusualperson.com v6.army v6.navy v6.rocks viewdns.net
    vizvaz.com vpndns.net webhop.biz webhop.info webhop.me webhop.net webhop.org webok.net wifizone.org wikaba.com work.gd workisboring.com worse-than.tv
    writesthisblog.com www1.biz wwwhost.biz wwwhost.us x24hr.com x3322.net x443.pw xubi.org xxuz.com xxxy.biz xxxy.info ydns.eu ygto.com youdontcare.com yourtrap.com
    yyuyy.com zyns.com zzux.com`.trim().split(/\s+/);
  const ESPACIOS_DE_EMPRESA = ['sharepoint.com',
    'qualtrics.com','arcgis.com','autodesk360.com','zendesk.com','freshdesk.com','service-now.com','myworkdayjobs.com','okta.com','atlassian.net','csod.com',
    'successfactors.com','dynamics.com','blackboard.com'];
  const SHARED_HOSTING_DOMAINS = [...DNS_DINAMICO, ...ESPACIOS_DE_EMPRESA.slice(1),
    'telegram.me','telegram.dog','legra.ph','graph.org',
    'typedream.app','gitbook.io','framer.ai','framer.media','framer.wiki','myshopify.com','azurefd.net','cprapid.com','cpanel.site','amplifyapp.com','elasticbeanstalk.com','cloudapp.azure.com','on.aws',
    'icp0.io','eth.limo','ondigitalocean.app','appwrite.network','altervista.org','run.app','hosted.app','wpenginepowered.com','chatgpt.site','bolt.host','base44.app',
    'cloudaccess.host','sellfy.store','wpdevcloud.com','jdevcloud.com','hstgr.cloud','base.shop','inbrowser.link','alwaysdata.net','live-website.com','webadorsite.com',
    'webador.com','plesk.page','linodeobjects.com','readthedocs.io','ai.studio','ts.net','zeabur.app','umso.co','hf.space','previewship.net','on-fleek.app','w3s.link',
    'hatenablog.com','substack.com','wixstudio.io','jimdofree.com','yolasite.com','mozellosite.com','squarespace.com','hubspotpagebuilder.com','mailchimpsites.com',
    'gamma.site','softr.app','glide.page','streamlit.app','gradio.live','loca.lt','serveo.net','localhost.run','ngrok.dev','ngrok-free.dev','tilda.ws','edgeone.app',
    'northflank.app','koyeb.app','on-forge.com','codeberg.page','b-cdn.net','js.org',
    'cloudinary.com', 'imgur.com', 'ibb.co', 'postimg.cc',
    'discord.com', 'discordapp.com', 'cdn.discordapp.com', 'media.discordapp.net',
    'telegra.ph', 'pastebin.com',
    'github.io', 'githubusercontent.com',
    'amazonaws.com', 'azurewebsites.net', 'herokuapp.com', 'netlify.app', 'vercel.app', 'firebaseapp.com', 'web.app',
    'blogspot.com', 'weebly.com', 'wixsite.com', 'glitch.me', 'repl.co', 'replit.dev', 'replit.app', 'pages.dev', 'surge.sh',
    'ngrok.io', 'ngrok-free.app', 'ngrok.app',
    'dropboxusercontent.com', 'googleusercontent.com',
    'sites.google.com', 'forms.gle', 'docs.google.com',
    'wasmer.app', 'onrender.com', 'fly.dev', 'railway.app', 'workers.dev', 'r2.dev', 'deno.dev', 'appspot.com',
    'webflow.io', 'framer.app', 'framer.website', 'lovable.app', 'canva.site', 'godaddysites.com', 'square.site', 'carrd.co', '000webhostapp.com',
  'drive.google.com', 'script.google.com', 'storage.googleapis.com', 'firebasestorage.googleapis.com', 'gist.github.com', 'gitlab.io', 'bitbucket.io', 'sharepoint.com', '1drv.ms', 'onedrive.live.com', 'blob.core.windows.net', 'web.core.windows.net', 'notion.site', 'wordpress.com', 'ipfs.io', 'dweb.link', 'translate.goog',
    'cloudfront.net', 'mediafire.com', 'mega.nz', 'archive.org', 'jsdelivr.net', 'unpkg.com', 'sourceforge.net', 'wetransfer.com', 'catbox.moe', 'gofile.io', 'volces.com', 'aliyuncs.com', 'myqcloud.com',
    'forms.office.com', 'jotform.com', 'typeform.com', 'linktr.ee', 't.me', '0zz0.com', 'oraclecloud.com','digitaloceanspaces.com','backblazeb2.com','wasabisys.com', 'lynk.id','mez.ink','taplink.cc','beacons.ai','bio.link'
  ,
    'duckdns.org','ddns.net','hopto.org','zapto.org','sytes.net','servehttp.com','dynv6.net','trycloudflare.com','strikingly.com','webnode.page','jimdosite.com','hostingersite.com','wixstudio.com',
    'anondns.net','cloudns.cl','ddnsking.com','gleeze.com','gotdns.ch','kozow.com','linkpc.net','myftp.biz','mywire.org','publicvm.com','webredirect.org','myq-see.com','accesscam.org','16mb.com','1apps.com','atwebpages.com','c1.biz','esy.es','hol.es','ueuo.com','sportsontheweb.net','medianewsonline.com','doodlekit.com','kiwibox.com','hostingerapp.com','bubbleapps.io','csb.app','pantheonsite.io','pythonanywhere.com','frge.io','appdomain.cloud','mykajabi.com','myportfolio.com','mystrikingly.com','weeblysite.com','getresponsepages.com','constantcontactpages.com','clickfunnels.com','tumblr.com','website.yandexcloud.net',
    'azureedge.net','azurestaticapps.net','firebaseio.com','dropboxapi.com','cdn.shopify.com','airtable.com','tally.so','doc.clickup.com','docs.zoho.com','larksuite.com','create.piktochart.com','hipdf.com','imgbb.com','paste.ee','hastebin.com','anonfiles.com','dropmefiles.com','filetransfer.io','tmpfiles.org','ufile.io','sendspace.com','mydrive.ch','usrfiles.com','spideroak.com','ws.onehub.com','share.sender.net','public.3.basecamp.com','webhook.site',
    'created.app','v0.app','manus.space','emergent.host','apper.so','10web.site','craftum.io','framer.wiki','edgeone.dev','edgeone.app','daftpage.com','zapier.app','ghost.io','readme.io','arweave.net',
    'systeme.io','tem3.io','iceiy.com','webcindario.com','mybluehost.me','temporary.site','mooo.com'];
  const SUFIJOS_DOBLES = ['com.do','gob.do','gov.do','org.do','net.do','edu.do','sld.do','web.do','art.do','mil.do',
    'co.uk','org.uk','com.br','com.mx','com.co','com.ar','com.pe','com.ve','com.ec','com.pa','co.cr','com.gt','com.sv','com.hn','com.ni','com.pr','com.es','com.au','co.jp'];
  const SUFIJOS_DE_REGISTRO = [
    'it.com','co.com','us.com','eu.com','uk.com','us.cc','sa.com','in.net','com.de','eu.org','co.ua','com.ru','gr.com','de.com','jp.net','eu.cc','za.com','pp.ua','biz.ua',
    'com.se','ru.com','cn.com','net.ru','org.ru','br.com','gb.net','us.org','cc.cd','uk.net','ec.cc','de5.net','dpdns.org','qzz.io','africa.com','jpn.com','co.nl','co.no',
    'co.cz','hu.net','se.net','mex.com','my.id','biz.id','web.id'];
  const SUFIJO_GENERICO = /^(com|net|org|gob|gov|edu|mil|web|art|sld|co|ac|or|ne|go|nom|info)\.[a-z]{2}$/;
  const REGION_DE_NUBE = /^([a-z0-9-]+\.)?cloudapp\.azure\.com$|^(([a-z0-9-]+\.)?[a-z]{2}(-[a-z]+)+-\d\.)?on\.aws$/;
  function esSufijoPublico(host){ return SUFIJO_GENERICO.test(host) || REGION_DE_NUBE.test(host) || SUFIJOS_DOBLES.includes(host) || SUFIJOS_DE_REGISTRO.includes(host); }
  function matchSufijo(host, lista){ return lista.find(d => host === d || host.endsWith('.' + d)) || null; }
  function trustedDomainMatch(host){
    if(matchSufijo(host, SHARED_HOSTING_DOMAINS)) return null;
    const m = matchSufijo(host, TRUSTED_DOMAINS);
    if(m) return m;
    const deMarca = TLD_DE_MARCA[host.split('.').pop()];
    if(deMarca) return deMarca;
    const b = BRANDS.find(x => x.confianza && x.confianza.test(host));
    return b ? b.nombre : null;
  }
  const NOMBRE_AL_AZAR_NORMAL = [...ESPACIOS_DE_EMPRESA,'hstgr.cloud','tilda.ws','eth.limo','hatenablog.com','base.shop','chatgpt.site','cloudfront.net','amazonaws.com','windows.net','azurewebsites.net','googleusercontent.com','googleapis.com','volces.com','aliyuncs.com','myqcloud.com','firebaseapp.com','web.app','appspot.com','herokuapp.com','oraclecloud.com','digitaloceanspaces.com','backblazeb2.com',
    'myshopify.com','azurefd.net','run.app','hosted.app','amplifyapp.com','ondigitalocean.app','elasticbeanstalk.com','cloudapp.azure.com','on.aws','icp0.io','cprapid.com','linodeobjects.com','b-cdn.net','ts.net','autodesk360.com'];
  function sharedHostingMatch(host){ return matchSufijo(host, SHARED_HOSTING_DOMAINS); }
  const SOLO_URL_DOMAINS = [...ESPACIOS_DE_EMPRESA,
    'graph.org','telegram.dog','telegram.me','legra.ph','discord.gg','medium.com','surveymonkey.com','surveygizmo.com','alchemer.com','zohopublic.com','zfrmz.com','form.run',
    '123formbuilder.com','cognitoforms.com','formstack.com','smartsheet.com','forms.app','fillout.com','paperform.co','formsite.com','wufoo.com','jotform.me','jotform.us',
    'jotfor.ms','hsforms.com','gamma.app','coda.io','clickup.com','miro.com','padlet.com','evernote.com','lucid.app','pcloud.com','pcloud.link','terabox.com','4shared.com',
    'krakenfiles.com','pixeldrain.com','uploadfiles.io','files.fm','icedrive.net','workupload.com','file.io','fromsmash.com','transfernow.net','swisstransfer.com',
    'sendgb.com','we.tl','issuu.com','scribd.com','slideshare.net','prezi.com','flipsnack.com','dochub.com','pandadoc.com','justpaste.it','rentry.co','rentry.org',
    'controlc.com','write.as','huggingface.co','codepen.io','cdpn.io','codesandbox.io','jsfiddle.net','replit.com','codeberg.org','gitbook.com','behance.net','flickr.com',
    'gyazo.com','prnt.sc','soundcloud.com','eventbrite.com','calendly.com','bio.site','solo.to','campsite.bio','lnk.bio','linkin.bio','msha.ke','hoo.be','about.me',
    'allmylinks.com','milkshake.app','direct.me','flow.page','mailchi.mp','list-manage.com','sendgrid.net','signal.me','signal.group','line.me','viber.com','m.me','vk.me',
    'app.link','page.link','onelink.me','smart.link','sng.link','adj.st','qr.io','wix.com','akamai.net','akamaized.net','akamaihd.net','akamaiedge.net','edgekey.net',
    'edgesuite.net','fastly.net','cdn77.org','cloudflare.net','trafficmanager.net','awsapps.com',
    'amazonaws.com','cloudfront.net','googleusercontent.com','googleapis.com','sites.google.com','docs.google.com',
    'drive.google.com','script.google.com','forms.gle','appspot.com','firebaseapp.com','web.app','blogspot.com','translate.goog',
    'sharepoint.com','1drv.ms','onedrive.live.com','windows.net','azurewebsites.net','github.io','githubusercontent.com','gist.github.com',
    'cloudinary.com','imgur.com','ibb.co','postimg.cc','discord.com','discordapp.com','discordapp.net','telegra.ph','pastebin.com',
    'dropboxusercontent.com','ipfs.io','dweb.link',
    'mediafire.com','mega.nz','archive.org','jsdelivr.net','unpkg.com','sourceforge.net','wetransfer.com','catbox.moe','gofile.io','volces.com','aliyuncs.com','myqcloud.com',
    'forms.office.com','jotform.com','typeform.com','linktr.ee','t.me','0zz0.com',
    'oraclecloud.com','digitaloceanspaces.com','backblazeb2.com','wasabisys.com',
    'lynk.id','mez.ink','taplink.cc','beacons.ai','bio.link',
    'azureedge.net','azurestaticapps.net','firebaseio.com','dropboxapi.com','cdn.shopify.com','airtable.com','tally.so','doc.clickup.com','docs.zoho.com','larksuite.com','create.piktochart.com','hipdf.com','imgbb.com','paste.ee','hastebin.com','anonfiles.com','dropmefiles.com','filetransfer.io','tmpfiles.org','ufile.io','sendspace.com','mydrive.ch','usrfiles.com','spideroak.com','ws.onehub.com','share.sender.net','public.3.basecamp.com','webhook.site'];
  function soloUrlHost(host){
    if(isIpHost(host) || esSufijoPublico(host) || matchSufijo(host, SOLO_URL_DOMAINS) || matchSufijo(host, SHORTENERS)) return true;
    const raiz = sharedHostingMatch(host);
    return !!raiz && (host === raiz || host === 'www.' + raiz);
  }
  function esOficialRD(host){ return matchSufijo(host, DR_OFFICIAL); }
  function dominioRegistrable(host){
    const partes = host.split('.');
    if(partes.length <= 2) return host;
    const ult2 = partes.slice(-2).join('.');
    if(SUFIJOS_DOBLES.includes(ult2) || SUFIJOS_DE_REGISTRO.includes(ult2)) return partes.slice(-3).join('.');
    return ult2;
  }
  function punyDecode(input){
    const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
    let n = 128, i = 0, bias = 72;
    const out = [];
    let b = input.lastIndexOf('-');
    if(b < 0) b = 0;
    for(let j = 0; j < b; j++) out.push(input.charCodeAt(j));
    const adapt = (delta, num, first) => {
      delta = first ? Math.floor(delta / damp) : delta >> 1;
      delta += Math.floor(delta / num);
      let k = 0;
      while(delta > ((base - tMin) * tMax) >> 1){ delta = Math.floor(delta / (base - tMin)); k += base; }
      return k + Math.floor((base - tMin + 1) * delta / (delta + skew));
    };
    for(let idx = b > 0 ? b + 1 : 0; idx < input.length;){
      const oldi = i;
      for(let w = 1, k = base; ; k += base){
        if(idx >= input.length) throw new Error('punycode');
        const c = input.charCodeAt(idx++);
        const digit = c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : base;
        if(digit >= base) throw new Error('punycode');
        i += digit * w;
        const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if(digit < t) break;
        w *= base - t;
      }
      bias = adapt(i - oldi, out.length + 1, oldi === 0);
      n += Math.floor(i / (out.length + 1));
      i %= out.length + 1;
      out.splice(i++, 0, n);
    }
    return String.fromCodePoint(...out);
  }
  function hostAUnicode(host){
    return host.split('.').map(l => {
      if(!l.startsWith('xn--')) return l;
      try{ return punyDecode(l.slice(4)); }catch(e){ return l; }
    }).join('.');
  }
  const CONFUSABLES = {
    'а':'a','е':'e','о':'o','р':'p','с':'c','у':'y','х':'x','і':'i','ј':'j','ѕ':'s','ԁ':'d','һ':'h','ӏ':'l','ԛ':'q','ԝ':'w','ɡ':'g',
    'α':'a','ο':'o','ν':'v','ε':'e','ι':'i','ρ':'p','τ':'t','κ':'k','υ':'u','χ':'x',
    'ı':'i','ɩ':'i','ł':'l','ø':'o','đ':'d'
  };
  const SUSTITUCIONES = [['0','o'],['1','l'],['3','e'],['4','a'],['5','s'],['7','t'],['rn','m'],['vv','w']];
  function esqueleto(s){
    let r = s.normalize('NFD').replace(/[\u0300-\u036f]/g, '');
    r = [...r].map(c => CONFUSABLES[c] || c).join('');
    return r.toLowerCase();
  }
  function sinSustituciones(s){
    let r = s;
    SUSTITUCIONES.forEach(([a,b]) => { r = r.split(a).join(b); });
    return r;
  }
  function escrituras(s){
    const set = new Set();
    for(const c of s){
      if(/[0-9-]/.test(c)) continue;
      if(/[a-z\u00C0-\u024F]/i.test(c)) set.add('latin');
      else if(/[\u0400-\u04FF]/.test(c)) set.add('cirilico');
      else if(/[\u0370-\u03FF]/.test(c)) set.add('griego');
      else set.add('otro');
    }
    return set;
  }
  function etiquetaEnganosa(l){
    const e = escrituras(l);
    if(e.has('latin') && (e.has('cirilico') || e.has('griego'))) return true;
    if(e.size === 1 && (e.has('cirilico') || e.has('griego'))) return [...l].every(c => /[0-9-]/.test(c) || CONFUSABLES[c]);
    return false;
  }
  const NO_IMITAN = new Set(['mail','email','clavo','clara','claros','claron','alice','alicia','justice','apply','ample','apples','maple','amazonas','amazona','promedica','goggle','lexpress','express','popul','edesa','outlooks','netflux','fedora','facebooks','telegraf','telegraaf','telegrama','cooking','looking','hooking','ledge','edger','hedger','lodger','claud','clause','docsign','doc2sign','openani']);
  const visual = s => s.replace(/[il1]/g, 'l').replace(/0/g, 'o').replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/(.)\1{2,}/g, '$1');
  function distancia(a, b){
    const d = Array.from({length: a.length + 1}, (_, i) => [i]);
    for(let j = 1; j <= b.length; j++) d[0][j] = j;
    for(let i = 1; i <= a.length; i++){
      for(let j = 1; j <= b.length; j++){
        const cost = a[i-1] === b[j-1] ? 0 : 1;
        d[i][j] = Math.min(d[i-1][j] + 1, d[i][j-1] + 1, d[i-1][j-1] + cost);
        if(i > 1 && j > 1 && a[i-1] === b[j-2] && a[i-2] === b[j-1]) d[i][j] = Math.min(d[i][j], d[i-2][j-2] + 1);
      }
    }
    return d[a.length][b.length];
  }
  function extractHost(raw){
    let s = raw.trim();
    if(!/^https?:\/\//i.test(s)) s = 'http://' + s;
    try{
      const u = new URL(s);
      if(!['http:','https:'].includes(u.protocol)) return null;
      return {host: u.hostname.toLowerCase().replace(/\.$/, ''), full: u.toString(), path: u.pathname, usuario: u.username, puerto: u.port};
    }catch(e){ return null; }
  }
  function isIpHost(host){ return /^\d{1,3}(\.\d{1,3}){3}$/.test(host); }
  function esDominioValido(host){
    if(isIpHost(host)) return true;
    return host.length <= 253 && /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+(xn--[a-z0-9-]{1,59}|[a-z]{2,63})$/i.test(host);
  }
  function pareceCorreo(valor){
    const v = valor.trim();
    if(/^https?:\/\//i.test(v)) return false;
    return /^[^\s@\/]+@[^\s@\/]+\.[^\s@\/]+$/.test(v);
  }
  const MARCA = '[OCULTO]';
  const NOMBRES_EXACTOS = new Set(['code','sid','key','pin','sig','nonce','state','ticket','user','usuario','username',
    'login','mail','tel','movil','account','cuenta','iban','dni','documento','ssn','pass','pwd','saml','samlresponse',
    'samlrequest','hash','mfa','vcode','magic','u','e','p','id','uid','userid','cid','rut','nit','curp','nss','sess','pw','psw','pss','cred','otc','tan','cod']);
  const FRAGMENTOS = ['token','passw','contrasen','clave','secret','session','sesion','apikey','otp','jwt','cedula',
    'credential','credencial','signature','firma','cvv','cvc','tarjeta','card','email','correo','phone','telefono',
    'celular','whatsapp','auth','bearer','cookie','verif','recovery','reset','invite','invitacion','oauth','amz','goog','sessid','codigo','code'];
  const RE_EMAIL = /[A-Za-z0-9._%+-]+(@|%40)[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
  const RE_CEDULA = /(^|[^0-9])\d{3}[- .]?\d{7}[- .]?\d([^0-9]|$)/;
  const RE_TEL_DO = /(^|[^0-9])(\+?1[- .]?)?\(?(809|829|849)\)?[- .]?\d{3}[- .]?\d{4}([^0-9]|$)/;
  function nombreSensible(nombre){
    const n = String(nombre).toLowerCase().replace(/[^a-z0-9]/g, '');
    return !!n && (NOMBRES_EXACTOS.has(n) || FRAGMENTOS.some(f => n.includes(f)));
  }
  function luhn(d){
    let suma = 0, doble = false;
    for(let i = d.length - 1; i >= 0; i--){ let x = d.charCodeAt(i) - 48; if(doble){ x *= 2; if(x > 9) x -= 9; } suma += x; doble = !doble; }
    return suma % 10 === 0;
  }
  function tieneTarjeta(v){
    return (v.match(/\d[\d -]{11,22}\d/g) || []).some(x => { const d = x.replace(/\D/g, ''); return d.length >= 13 && d.length <= 19 && luhn(d); });
  }
  function pareceToken(v){
    if(!v || v.length < 16) return false;
    if(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(v)) return true;
    if(/^[a-f0-9]{16,}$/i.test(v)) return true;
    return v.length >= 20 && /^[A-Za-z0-9_\-%.~+/=]+$/.test(v) && /\d/.test(v) && /[A-Za-z]/.test(v);
  }
  function base64ConCorreo(v){
    if(!/^[A-Za-z0-9+/_-]{8,}={0,2}$/.test(v) || v.length > 512) return false;
    try{
      let b = v.replace(/-/g, '+').replace(/_/g, '/');
      while(b.length % 4) b += '=';
      return RE_EMAIL.test(atob(b));
    }catch(e){ return false; }
  }
  function tipoSensible(valor){
    let v = String(valor == null ? '' : valor);
    try{ v = decodeURIComponent(v); }catch(e){}
    if(!v) return null;
    if(RE_EMAIL.test(v) || base64ConCorreo(v)) return 'correo';
    if(tieneTarjeta(v)) return 'tarjeta';
    if(RE_CEDULA.test(v)) return 'cedula';
    if(RE_TEL_DO.test(v)) return 'telefono';
    if(pareceToken(v)) return 'token';
    if(/\d{10,}/.test(v)) return 'numero';
    return null;
  }
  const PASO_CUENTA = /^(reset|restablec\w*|recover\w*|recuper\w*|verif\w*|confirm\w*|activ\w*|validat\w*|validar|invit\w*|unsubscribe|magic\w*|token|otp|auth|oauth|sso|session|sesion|passw\w*|contrasena|clave|codigo|code|unlock|desbloque\w*)$/;
  const esPasoCuenta = s => String(s).toLowerCase().split(/[-_.]/).some(p => PASO_CUENTA.test(p));
  function pareceCodigo(v){
    if(/^\d{4,}$/.test(v)) return true;
    if(!/^[A-Za-z0-9_-]{5,}$/.test(v)) return false;
    const saltos = (v.match(/[a-z][A-Z]/g) || []).length;
    if(saltos < 2 && /^([a-z]+\d{0,2}|\d{1,4})([-_]([a-z]+\d{0,2}|\d{1,4}))*$/i.test(v)) return false;
    return saltos >= 3 || (/\d/.test(v) && /[A-Za-z]/.test(v));
  }
  const NOMBRES_COMUNES = /^(utm\w*|lang|hl|locale|ref|page|pagina|step|paso|ver|version|cat|categoria|source|campaign|format|size|theme)$/;
  function valorOpaco(nombre, valor){
    if(NOMBRES_COMUNES.test(String(nombre).toLowerCase())) return false;
    return /^\d{5,}$/.test(valor) || (valor.length >= 6 && /\d/.test(valor) && /[A-Za-z]/.test(valor) && !/^[\w-]+(\.[\w-]+)+(\/|$)/.test(valor) && !/^\//.test(valor));
  }
  function sanearUrl(entrada, profundidad){
    profundidad = profundidad || 0;
    let u;
    try{ u = new URL(entrada); }catch(e){ return null; }
    if(u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    const tipos = new Set();
    if(u.username || u.password){ u.username = ''; u.password = ''; tipos.add('credenciales'); }
    if(u.hash){ if(/[=@]/.test(u.hash) || tipoSensible(u.hash.slice(1))) tipos.add('fragmento'); u.hash = ''; }
    u.pathname = u.pathname.split('/').map((seg, k, segs) => seg.split(';').map((parte, i) => {
      const eq = parte.indexOf('=');
      if(i > 0 && eq > 0){
        const nombre = parte.slice(0, eq);
        if(nombreSensible(nombre) || tipoSensible(parte.slice(eq + 1))){ tipos.add('parametro'); return nombre + '=' + MARCA; }
        return parte;
      }
      const t = tipoSensible(parte) || (k > 0 && esPasoCuenta(segs[k - 1]) && pareceCodigo(parte) ? 'codigo' : null);
      if(t){ tipos.add(t); return MARCA; }
      return parte;
    }).join(';')).join('/');
    const pares = Array.from(u.searchParams);
    if(pares.length > 40){ u.search = ''; tipos.add('parametro'); }
    else if(pares.length){
      const limpios = pares.map(([nombre, valor]) => {
        if(nombreSensible(nombre)){ tipos.add('parametro'); return [nombre, MARCA]; }
        if(/^https?:\/\//i.test(valor) && profundidad < 2){
          const dentro = sanearUrl(valor, profundidad + 1);
          if(dentro){ dentro.tipos.forEach(x => tipos.add(x)); return [nombre, dentro.url]; }
          tipos.add('parametro'); return [nombre, MARCA];
        }
        const t = tipoSensible(valor) || (valorOpaco(nombre, valor) ? 'parametro' : null);
        if(t){ tipos.add(t); return [nombre, MARCA]; }
        return [nombre, valor];
      });
      u.search = '';
      limpios.forEach(([n, v]) => u.searchParams.append(n, v));
    }
    return {url: u.toString(), tipos: Array.from(tipos)};
  }
  function ocultarTokens(fullUrl){
    const r = sanearUrl(fullUrl);
    if(!r) return {url: fullUrl, oculto: false, tipos: []};
    return {url: r.url, oculto: r.tipos.length > 0, tipos: r.tipos};
  }
  const NOMBRE_TIPO = {credenciales: 'usuario y clave', fragmento: 'datos tras la “#”', parametro: 'parámetros de sesión o de identidad',
    correo: 'un correo', tarjeta: 'un número de tarjeta', cedula: 'una cédula', telefono: 'un teléfono', token: 'un token de sesión', codigo: 'un código de un solo uso', numero: 'un número largo'};
  function listaTipos(tipos){
    const n = tipos.filter(t => t !== 'fragmento' || tipos.length === 1).map(t => NOMBRE_TIPO[t]).filter(Boolean);
    if(n.length <= 1) return n[0] || 'datos personales';
    return n.slice(0, -1).join(', ') + ' y ' + n[n.length - 1];
  }
  const PEGADAS = SUSPICIOUS_WORDS.concat(['online','enlinea','linea','premios','promo','promocion','oferta','ofertas','regalo','bono','sorteo','ganador',
    'app','web','movil','rd','pagos','pay','cliente','clientes','seguro','segura','acceso','ingreso','ingresar','entrar','portal','banca','personal','empresas',
    'servicio','servicios','ayuda','aviso','alerta','factura','recarga','prestamo','prestamos','paquete','envio','envios','tracking','entrega','aduana','id','support','help','signin','rewards','wallet','home','official','center']);
  const HABLAN_DE_MARCAS = ['fandom.com','softonic.com','uptodown.com','aptoide.com','malavida.com','skilljar.com'];
  function apareceMarca(texto, clave, comun){
    if(!comun) return texto.includes(clave) ? 'exacta' : null;
    for(const tok of texto.split(/[^a-z0-9]+/)){
      if(tok === clave) return 'exacta';
      const resto = tok.startsWith(clave) ? tok.slice(clave.length) : tok.endsWith(clave) ? tok.slice(0, -clave.length) : null;
      if(resto && (/^\d+$/.test(resto) || PEGADAS.includes(resto.replace(/\d+$/, '')))) return 'pegada';
    }
    return null;
  }
  const ESTADO = [
    {nombre:'Supérate', palabras:['superate']},
    {nombre:'el Bono Navideño del Gobierno', unicos:['bononavideno','bononavidad','brisitanavidena']},
    {nombre:'el Plan Social de la Presidencia', unicos:['plansocialpresidencia','plansocialdelapresidencia'], oficinas:['plansocial']},
    {nombre:'SIUBEN', unicos:['siuben']},
    {nombre:'ADESS', siglas:['adess']},
    {nombre:'SeNaSa', siglas:['senasa']},
    {nombre:'la Tesorería de la Seguridad Social', siglas:['tss'], oficinas:['seguridadsocial','tesoreriaseguridadsocial']},
    {nombre:'IDOPPRIL', unicos:['idoppril']},
    {nombre:'DIGESETT', unicos:['digesett']},
    {nombre:'INTRANT', siglas:['intrant'], oficinas:['licencias','licenciadeconducir']},
    {nombre:'Paso Rápido', siglas:['pasorapido']},
    {nombre:'INPOSDOM', unicos:['inposdom']},
    {nombre:'Aduanas', oficinas:['aduanas','aduana']},
    {nombre:'Impuestos Internos', siglas:['impuestosinternos']},
    {nombre:'Pasaportes', oficinas:['pasaportes','pasaporte']},
    {nombre:'Migración', oficinas:['migracion']},
    {nombre:'la Junta Central Electoral', siglas:['jce'], oficinas:['juntacentralelectoral']},
    {nombre:'la Policía Nacional', oficinas:['policianacional','policia']},
    {nombre:'la Procuraduría', oficinas:['procuraduria']},
    {nombre:'el Ministerio de Educación', siglas:['minerd'], oficinas:['ministeriodeeducacion']},
    {nombre:'el Ministerio de Trabajo', oficinas:['ministeriodetrabajo']},
    {nombre:'el Ministerio de Salud Pública', oficinas:['saludpublica','ministeriodesalud']},
    {nombre:'INABIE', unicos:['inabie']},
    {nombre:'INFOTEP', unicos:['infotep']},
    {nombre:'INDOTEL', siglas:['indotel']},
    {nombre:'Pro Consumidor', siglas:['proconsumidor']},
    {nombre:'PROMESE/CAL', siglas:['promesecal','promese']},
    {nombre:'INAPA', siglas:['inapa']},
    {nombre:'CAASD', siglas:['caasd']},
    {nombre:'el Banco Agrícola', siglas:['bagricola'], oficinas:['bancoagricola']},
    {nombre:'la Presidencia', oficinas:['presidencia']},
    {nombre:'el Gobierno dominicano', oficinas:['gobierno']}
  ];
  const DEL_PAIS = ['rd','dominicana','dominicano','republicadominicana','repdom','gobdo','govdo'];
  const AYUDA_DIRECTA = ['bono','bonos','subsidio','subsidios','tarjeta','tarjetas','cedula','consulta','consultas','consultar','beneficiario','beneficiarios','navideno','navidena'];
  const TRAMITE = AYUDA_DIRECTA.concat(['ayuda','ayudas','beca','becas','beneficio','beneficios','incentivo','incentivos','navidad','registro','registrar','registrate','inscripcion',
    'inscribete','solicitud','solicitar','solicita','multa','multas','pago','pagos','pagar','cobro','cobrar','retiro','retirar','dinero','verificar','verifica','verificacion','validar',
    'renovar','renovacion','cita','citas','activar','activacion','reclamar','reclama','actualizar','deuda','factura','afiliado','afiliados','afiliacion','licencia','licencias']);
  const RELLENO = ['mi','tu','su','el','la','los','de','del','por','para','con','en','linea','enlinea','online','app','web','portal','programa','plan','social','sociales','sistema','oficial','nuevo','nueva','servicio','servicios'];
  const VOCABULARIO = [...new Set(DEL_PAIS.concat(TRAMITE, RELLENO, ['gob','gov','gobierno','presidencia']))].sort((a, b) => b.length - a.length);
  const PAIS_HISPANO = /\.(ar|bo|cl|cr|cu|ec|es|gt|hn|mx|ni|pa|pe|py|sv|uy|ve|com\.co)$/;
  function enPalabras(texto){
    const visto = new Map();
    const sigue = i => {
      if(i === texto.length) return [];
      if(visto.has(i)) return visto.get(i);
      let r = null;
      const num = /^\d+/.exec(texto.slice(i));
      if(num) r = sigue(i + num[0].length);
      else for(const p of VOCABULARIO){
        if(!texto.startsWith(p, i)) continue;
        const resto = sigue(i + p.length);
        if(resto){ r = [p].concat(resto); break; }
      }
      visto.set(i, r);
      return r;
    };
    return sigue(0);
  }
  const deNombre = n => (n.startsWith('el ') ? 'del ' + n.slice(3) : 'de ' + n);
  function nombraAlEstado(texto, otraSenal){
    const partes = texto.split('.').concat(texto).map(t => t.replace(/[^a-z0-9]/g, '')).filter(t => t && t.length <= 100);
    for(const t of partes){
      const tiene = (lista, ps) => ps.some(p => lista.includes(p));
      const salida = (nombre, clave, ps) => ({nombre, clave, gancho: tiene(TRAMITE, ps) || tiene(['gob','gov','gobdo','govdo'], ps)});
      for(const e of ESTADO){
        for(const [grupo, claves] of [['unicos', e.unicos], ['siglas', e.siglas], ['palabras', e.palabras], ['oficinas', e.oficinas]]){
          for(const k of claves || []){
            const i = t.indexOf(k);
            if(i < 0) continue;
            const antes = enPalabras(t.slice(0, i)), despues = enPalabras(t.slice(i + k.length));
            const ps = (antes || []).concat(despues || []);
            if(grupo === 'unicos') return salida(e.nombre, k, ps);
            if(!antes || !despues) continue;
            const pais = tiene(DEL_PAIS, ps), gob = tiene(['gob','gov'], ps);
            if(grupo === 'siglas' && (pais || gob || tiene(TRAMITE, ps))) return salida(e.nombre, k, ps);
            if(grupo === 'palabras' && (pais || gob || tiene(AYUDA_DIRECTA, ps))) return salida(e.nombre, k, ps);
            if(grupo === 'oficinas' && (pais || gob) && (otraSenal || tiene(TRAMITE, ps) || tiene(['gob','gov','gobdo','govdo'], ps))) return salida(e.nombre, k, ps);
          }
        }
      }
      const ps = enPalabras(t);
      if(!ps) continue;
      const ayuda = ps.find(p => /^(bonos?|subsidios?|ayudas?|becas?)$/.test(p));
      if(ayuda && tiene(['gob','gov','gobdo','govdo'], ps)) return {nombre: 'una ayuda del Gobierno', clave: ayuda, gancho: true};
      if(ayuda && /^(bono|subsidio)/.test(ayuda) && tiene(DEL_PAIS, ps) && otraSenal) return {nombre: 'una ayuda del Gobierno', clave: ayuda, gancho: false};
    }
    return null;
  }
  const GOBIERNO_EXTRANJERO = /\.(gov|mil|edu)$|\.(gob|gov|gouv|edu|ac|go|mil)\.[a-z]{2}$/;
  const RE_EJECUTABLE = /\.(exe|scr|msi|apk|apks|xapk|sh|elf|mips|mipsel|mpsl|arm[4-7]?|m68k|ppc|sh4|spc|ps1|vbs|hta|jar|bat|cmd|lnk|iso|img|dmg|pkg)$/i;
  const esIpPrivada = h => /^(10|127|0)\.|^192\.168\.|^169\.254\.|^172\.(1[6-9]|2\d|3[01])\.|^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(h);
  const FALSA_TERMINACION = /^(com|org|gov|gob)-[a-z0-9-]+$/;
  const GANCHOS = ['multa','multas','infraccion','infracciones','peaje','paquete','envio','entrega','aduana','aduanas','factura','reclamar','bono','bonos','regalo','navidad','billetera',
    'signin','logon','verif','wallet','airdrop','claim','reward','rewards','toll','tolls','delivery','tracking','appeal','invoice','billing','refund','unlock','recovery','captcha'];
  const HERRAMIENTAS_IA = ['claude','chatgpt','openai','anthropic','deepseek','gemini','copilot','perplexity','codex','ollama','openclaw','midjourney'];
  const INSTALAR = ['setup','install','installer','instalar','download','descargar','descarga','desktop','code','cli','beta','invite','invites','invitation','invitations','ads','premium','gratis','login','update'];
  const COMPROBAR = ['verif','verify','verification','verificacion','check','human','humano','robot','cloudflare','google','security','secure','service','browser'];
  const palabrasDe = t => t.split(/[^a-z0-9]+/).map(p => p.replace(/\d+$/, '')).filter(Boolean);
  function tecnicasRecientes(c, add){
    const {host, propio, registrable, plataforma, imita, wordHost, tldRiesgo, ruta, rutaReal} = c;
    const etiqueta = registrable.split('.')[0];
    const palabras = palabrasDe(propio);
    const base = plataforma ? '' : propio.slice(0, -registrable.length - 1);
    if(/\.arpa$/.test(host)) add(65, 'Usa la zona técnica .arpa, reservada para el funcionamiento de internet. Ninguna página legítima vive ahí.', 'Estructura anómala');
    const falsaDo = !plataforma && /(^|\.)(com|gob|gov|org|net|edu)\.do-[a-z0-9-]+\.[a-z.]+$/.test(host);
    if(!plataforma && (falsaDo || (FALSA_TERMINACION.test(etiqueta) && base && base !== 'www'))){
      const visible = falsaDo ? host.slice(0, host.indexOf('.do-') + 3) : `${base}.${etiqueta.split('-')[0]}`;
      add(tldRiesgo || falsaDo ? 45 : 25, `Está escrito para que leas “${visible}”, pero lo que sigue al guion es parte del nombre: el dominio real es ${registrable}.`, 'Typosquatting de marca');
    }
    else if(!plataforma && tldRiesgo && (FALSA_TERMINACION.test(etiqueta) || /^(gov|gob)[a-z]{0,5}-|-(gov|gob)[a-z]{0,5}$/.test(etiqueta))) add(25, 'Imita la terminación de un sitio del gobierno o de una empresa dentro del nombre.', 'Typosquatting de marca');
    const gancho = !wordHost && (palabras.find(p => GANCHOS.includes(p)) || (/^multas?[a-z]{0,4}$/.test(etiqueta) ? 'multa' : null));
    if(gancho && (tldRiesgo || plataforma)) add(tldRiesgo < 2 ? 10 : /^(multa|infracci|peaje)/.test(gancho) ? 25 : 14, `El nombre usa la palabra “${gancho}”, un gancho habitual en mensajes falsos de multas, paquetes, premios y cuentas.`, 'Palabra de urgencia');
    if(palabras.some(p => /^(re)?captcha$/.test(p)) && palabras.some(p => COMPROBAR.includes(p))) add(35, 'El nombre simula una comprobación de “no soy un robot”. Si la página te pide copiar o pegar un comando, ciérrala: instala un programa malicioso.', 'Palabra de urgencia');
    const ia = HERRAMIENTAS_IA.find(h => palabras.some(p => p === h || (p.startsWith(h) && INSTALAR.includes(p.slice(h.length)))));
    if(ia && !plataforma && palabras.some(p => INSTALAR.includes(p) || (p.startsWith(ia) && INSTALAR.includes(p.slice(ia.length))))) add(imita ? 12 : 28, `Ofrece “${ia}” desde un dominio que no es el de su creador. Así se reparten instaladores falsos de herramientas de IA.`, 'Typosquatting de marca');
    if(plataforma === 'workers.dev' && /(^|\.)([a-z0-9-]+-s-account|[0-9a-f]{20,32})\.workers\.dev$/.test(host) && propio.includes('.')) add(50, 'La dirección tiene la forma que usan las páginas que roban cuentas de Microsoft 365 con un código de verificación.', 'Hosting instantáneo sospechoso');
    if(plataforma && /submit-appeal|appeal-form|\/help\/contact\/(\d{6,}|(\[|%5b)oculto)/.test(ruta)) add(50, `Imita el formulario de apelación de Facebook o Instagram desde ${plataforma}. Meta solo atiende apelaciones en sus propios sitios.`, 'Hosting instantáneo sospechoso');
    if(!plataforma && rutaReal.split('/').some(p => /^[A-Za-z0-9]{1,20}[~!@$][A-Za-z0-9]{1,20}!?$|^[A-Za-z0-9]{8,24}!$/.test(p) && /[a-z]/.test(p) && /[A-Z]/.test(p) && /\d/.test(p))) add(20, 'La ruta tiene la forma que generan los paquetes de phishing que roban la sesión aunque uses verificación en dos pasos.', 'Patrón generado automáticamente');
  }
  function puntosPorAntiguedad(dias){ return dias <= 7 ? 30 : dias <= 30 ? 20 : dias <= 90 ? 8 : 0; }
  function runHeuristics(parsed){
    const host = parsed.host;
    const findings = [];
    const add = (pts, text, cat) => findings.push({pts, text, cat});
    const registrable = dominioRegistrable(host);
    const etiqueta = registrable.split('.')[0];
    const unicode = hostAUnicode(host);
    const esIdn = unicode !== host;
    const oficialDe = BRANDS.find(b => esOficialDe(b, host));
    const protegido = trustedDomainMatch(host);
    const conocido = !!(oficialDe || protegido);
    const plataforma = protegido ? null : sharedHostingMatch(host);
    const enEmpresa = ESPACIOS_DE_EMPRESA.includes(plataforma);
    const propio = plataforma ? (host === plataforma ? '' : host.slice(0, -plataforma.length - 1)) : host;
    const esIp = isIpHost(host), ipPrivada = esIp && esIpPrivada(host);
    if(plataforma === 'translate.goog' && propio && !parsed.usuario){
      const original = propio.replace(/--/g, '\u0000').replace(/-/g, '.').replace(/\u0000/g, '-');
      if(original.includes('.')){
        const r = runHeuristics(Object.assign({}, parsed, {host: original}));
        r.findings.push({pts: 0, text: `Es ${original} visto a través del traductor de Google.`, cat: 'Info'});
        return Object.assign(r, {registrable: host, oficialDe: null});
      }
    }
    if(parsed.usuario){
      const citable = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(parsed.usuario) && !tipoSensible(parsed.usuario);
      add(citable ? 45 : 30, `El enlace esconde el dominio real detrás de una “@”: lo que aparece antes ${citable ? `(“${parsed.usuario}”) ` : ''}no es el sitio al que te lleva.`, 'Dominio oculto');
    }
    if(esIp){
      add(ipPrivada ? 0 : 30, ipPrivada ? 'Es una dirección de una red privada (tu casa u oficina), no un sitio público.' : 'Usa una dirección IP en vez de un nombre de dominio, algo raro en sitios legítimos.', ipPrivada ? 'Info' : 'IP como dominio');
    }
    if(parsed.puerto && !['80','443'].includes(parsed.puerto) && !ipPrivada){
      add(8, `Usa un puerto poco común (${parsed.puerto}).`, 'Estructura anómala');
    }
    const tld = host.split('.').pop();
    const tldRiesgo = conocido ? 0 : TLD_ALTO.includes(tld) ? 2 : TLD_MEDIO.includes(tld) ? 1 : 0;
    if(tldRiesgo === 2) add(20, `Termina en .${tld}, una extensión muy usada en campañas de phishing.`, 'TLD sospechoso');
    else if(tldRiesgo === 1) add(8, `Termina en .${tld}, una extensión con abuso frecuente.`, 'TLD sospechoso');
    const wordHost = conocido ? null : SUSPICIOUS_WORDS.find(w => propio.includes(w));
    const palabraClave = !!wordHost || /-/.test(propio) || tldRiesgo > 0;
    let marcaHit = null, imitaA = null;
    if(!conocido && !esIp && propio && !GOBIERNO_EXTRANJERO.test(host) && !matchSufijo(host, HABLAN_DE_MARCAS)){
      const propioUni = hostAUnicode(propio);
      const esq = esqueleto(propioUni);
      const esqSust = sinSustituciones(esq);
      const etiqSrc = plataforma ? propio.split('.').pop() : etiqueta;
      const etiqEsq = esqueleto(hostAUnicode(etiqSrc));
      const etiqSust = sinSustituciones(etiqEsq);
      buscar:
      for(const b of BRANDS){
        for(const k of b.claves){
          const comun = (b.comun || []).includes(k);
          const directa = apareceMarca(esq, k, comun);
          if(directa){
            const fuerte = b.tema ? !!wordHost || palabrasDe(propio).some(p => INSTALAR.includes(p)) : !comun || directa === 'pegada' || palabraClave || !!plataforma;
            marcaHit = {b, clave: k, tipo: fuerte ? 'mencion' : 'generica'}; break buscar;
          }
          if(k.length >= 5 && esqSust !== esq && apareceMarca(esqSust, k, comun)){ marcaHit = {b, clave: k, tipo: 'typo'}; break buscar; }
        }
      }
      if(!marcaHit && etiqSust.length >= 4 && !NO_IMITAN.has(etiqEsq)){
        let mejor = null;
        for(const b of BRANDS) for(const k of b.claves){
          if(k.length < 5) continue;
          const igualALaVista = etiqEsq !== k && visual(etiqEsq) === visual(k);
          const max = k.length >= 9 ? 2 : 1;
          const d = igualALaVista ? 0.5 : distancia(etiqSust, k);
          if(d > 0 && d <= max && (!mejor || d < mejor.d)) mejor = {b, clave: k, d, corta: (k.length <= 7 || d === 2) && !igualALaVista, muyCorta: k.length <= 7};
        }
        if(mejor) marcaHit = {b: mejor.b, clave: mejor.clave, tipo: mejor.corta && !wordHost && !/-/.test(propio) && tldRiesgo < 2 && (!plataforma || mejor.muyCorta) ? 'parecida' : 'typo'};
      }
      if((!marcaHit || marcaHit.tipo === 'generica' || marcaHit.tipo === 'parecida') && !PAIS_HISPANO.test(host)){
        const sinTld = t => (plataforma ? t : t.replace(/\.[^.]+$/, ''));
        const e = nombraAlEstado(sinTld(esq), palabraClave || !!plataforma) || (esqSust !== esq && nombraAlEstado(sinTld(esqSust), true));
        if(e) marcaHit = {b: {nombre: e.nombre, estado: true, gancho: e.gancho, oficiales: []}, clave: e.clave, tipo: 'mencion'};
      }
      if(esIdn){
        const enganosa = propioUni.split('.').some(etiquetaEnganosa);
        if(enganosa || (marcaHit && marcaHit.tipo !== 'generica' && marcaHit.tipo !== 'parecida')){
          add(40, `Usa letras de otro alfabeto que se ven iguales a las latinas (“${unicode}”)${marcaHit ? ' para imitar a ' + marcaHit.b.nombre : ''}.`, 'Homógrafo / punycode');
        }
      }
      if(enEmpresa && marcaHit && !marcaHit.b.gancho && marcaHit.tipo !== 'typo' && !esIdn && !SUSPICIOUS_WORDS.some(w => propio.replace(marcaHit.clave, '').includes(w))){
        add(5, `Es un espacio de trabajo en ${plataforma} que lleva el nombre ${deNombre(marcaHit.b.nombre)}. Muchas entidades los usan de verdad: confirma que te lo envió la entidad.`, 'Info');
        marcaHit = null;
      }
      if(marcaHit){
        const oficial = marcaHit.b.oficiales[0];
        const {clave, tipo, b} = marcaHit;
        if(b.estado){
          add(28, `Usa el nombre ${deNombre(b.nombre)}, pero no es un sitio del Estado: los oficiales terminan en .gob.do o .gov.do.`, 'Typosquatting de marca');
          if(b.gancho && !wordHost) add(10, 'Junta ese nombre con una ayuda, un pago o un trámite: así se arman las páginas falsas de bonos y multas.', 'Palabra de urgencia');
        }
        else if(tipo === 'typo') add(35, `Se parece mucho a “${clave}” (${b.nombre}), pero no es igual. El sitio oficial es ${oficial}.`, 'Typosquatting de marca');
        else if(tipo === 'mencion') add(28, `Usa el nombre de ${b.nombre}, pero no es su dominio oficial (${oficial}).`, 'Typosquatting de marca');
        else if(tipo === 'parecida') add(8, `Se escribe casi igual que “${clave}”. Si esperabas a ${b.nombre}, su sitio oficial es ${oficial}.`, 'Typosquatting de marca');
        else add(8, `Contiene la palabra “${clave}”, que coincide con ${b.nombre}. Su sitio oficial es ${oficial}.`, 'Typosquatting de marca');
      }
      const trampa = BRANDS.flatMap(b => b.oficiales).find(o => (`.${propio}`).includes(`.${o}.`) || (plataforma && propio.replace(/-?dotcom/, '.com').replace(/-/g, '.').includes(o)));
      if(trampa) add(plataforma ? 45 : 30, `Pone “${trampa}” al principio para parecer el sitio oficial, pero el dominio real es ${plataforma ? host : registrable}.`, 'Typosquatting de marca');
      else if(/(gob|gov)[.-]?do[.-]/.test(propio + (plataforma ? '.' : ''))) add(30, `Lleva “gob.do” dentro del nombre para parecer un sitio del Estado, pero el dominio real es ${plataforma ? host : registrable}.`, 'Typosquatting de marca');
    }
    imitaA = marcaHit ? {nombre: marcaHit.b.nombre, estado: !!marcaHit.b.estado} : null;
    const imita = !!marcaHit && (marcaHit.tipo === 'typo' || marcaHit.tipo === 'mencion');
    if(esIdn && !findings.some(f => f.cat === 'Homógrafo / punycode')){
      add(0, `Usa caracteres internacionales (“${unicode}”). Es normal en dominios con ñ, acentos u otros alfabetos.`, 'Info');
    }
    const shortenerHit = matchSufijo(host, SHORTENERS);
    if(shortenerHit) add(15, `Es un enlace acortado (${shortenerHit}) y no pudimos ver el destino real.`, 'Dominio acortado');
    if(!conocido){
      const hyphenCount = (unicode.match(/-/g) || []).length;
      if(hyphenCount >= 3) add(10, `El dominio tiene ${hyphenCount} guiones, un patrón común en dominios de suplantación.`, 'Estructura anómala');
      const profundidad = host.split('.').length - registrable.split('.').length;
      if(!plataforma && !GOBIERNO_EXTRANJERO.test(host) && profundidad >= 3) add(10, `Tiene ${profundidad} niveles de subdominio, algo inusual.`, 'Estructura anómala');
      if(unicode.length > 40 && !GOBIERNO_EXTRANJERO.test(host)) add(6, `El dominio es muy largo (${unicode.length} caracteres).`, 'Estructura anómala');
      const ruta = (parsed.path || '').toLowerCase();
      const wordPath = !wordHost && SUSPICIOUS_WORDS.find(w => ruta.includes(w));
      if(wordHost) add(12, `El dominio contiene la palabra “${wordHost}”, típica de páginas que buscan generar urgencia.`, 'Palabra de urgencia');
      else if(wordPath) add(5, `La ruta contiene la palabra “${wordPath}”.`, 'Palabra de urgencia');
      if(imita && (wordHost || wordPath) && tldRiesgo) add(18, 'Junta el nombre de una marca, una palabra de urgencia y una extensión riesgosa: así se arma la mayoría de las páginas falsas.', 'Typosquatting de marca');
      if(plataforma && !enEmpresa && !imita && ruta.length > 1){
        const b = BRANDS.find(x => x.claves.some(k => ruta.split(/[\/._-]+/).includes(k)));
        const e = b || ruta.split('/').slice(0, 10).map(t => nombraAlEstado(esqueleto(t.replace(/\./g, '-')), true)).find(Boolean);
        if(e) imitaA = {nombre: e.nombre, estado: !b};
        if(e) add(20, `Es una página gratuita en ${plataforma} que usa el nombre ${deNombre(e.nombre)} en su dirección.`, 'Hosting instantáneo sospechoso');
      }
      if(!esIp && !GOBIERNO_EXTRANJERO.test(host)) tecnicasRecientes({host, propio, registrable, plataforma, imita, wordHost, tldRiesgo, ruta, rutaReal: parsed.path || ''}, add);
    }
    const randomLabel = conocido || esIp || (plataforma && NOMBRE_AL_AZAR_NORMAL.includes(plataforma)) || GOBIERNO_EXTRANJERO.test(host) ? null : propio.split('.').find(l => {
      if(l.length < 5 || l.startsWith('xn--')) return false;
      const digits = (l.match(/\d/g) || []).length;
      return digits >= 3 && (digits / l.length) >= 0.25 && /[a-z]/i.test(l);
    });
    if(randomLabel){
      const grupos = randomLabel.match(/\d+/g) || [];
      const normal = grupos.length === 1 && grupos[0].length <= 4;
      add(normal ? 4 : 18, normal ? `El nombre “${randomLabel}” lleva varios números.` : `El segmento “${randomLabel}” mezcla letras y números de forma poco natural, típico de dominios generados en masa.`, 'Patrón generado automáticamente');
      if(plataforma) add(20, `Está en ${plataforma}, una plataforma de publicación gratuita e instantánea, con un subdominio aleatorio: patrón frecuente en phishing de corta duración.`, 'Hosting instantáneo sospechoso');
    }
    if(plataforma && imita) add(30, `Imita a una marca conocida desde ${plataforma}, una plataforma de publicación gratuita. Las entidades reales no atienden a sus clientes desde ahí.`, 'Hosting instantáneo sospechoso');
    if(!conocido && !ipPrivada && RE_EJECUTABLE.test(parsed.path || '')){
      const ext = parsed.path.split('.').pop().toLowerCase();
      if(esIp) add(35, `Descarga un programa (.${ext}) directamente desde una dirección IP: es la forma habitual de repartir malware.`, 'Estructura anómala');
      else if(ext === 'apk') add(18, 'Descarga una app de Android fuera de la tienda oficial. No la instales si te llegó por un mensaje.', 'Estructura anómala');
      else add(8, `Descarga un archivo ejecutable (.${ext}). Ábrelo solo si tú buscaste ese programa.`, 'Estructura anómala');
    }
    const score = Math.min(100, findings.reduce((s, f) => s + f.pts, 0));
    const reasons = findings.filter(f => f.pts > 0).map(f => f.text);
    const categories = [...new Set(findings.filter(f => f.pts > 0).map(f => f.cat))];
    const CATS_REVISION = ['Typosquatting de marca', 'Homógrafo / punycode', 'Dominio oculto', 'IP como dominio', 'Hosting instantáneo sospechoso'];
    const paraRevision = !ipPrivada && !conocido && (findings.some(f => CATS_REVISION.includes(f.cat) && f.pts >= 20) || score >= 25);
    return {score, findings, reasons, categories, registrable, unicode: esIdn ? unicode : null, oficialDe, imitaA, paraRevision};
  }
  const APOYO = {desde: 50, suma: 15, independientes: ['vt', 'virustotal', 'urlhaus', 'indicadores', 'ia']};
  function puntajeConApoyo(puntajes, apoya){
    if(!apoya || puntajes.some(([, p]) => p >= 65)) return 0;
    const m = Math.max(0, ...puntajes.filter(([f]) => APOYO.independientes.includes(f)).map(([, p]) => p));
    return m >= APOYO.desde ? m + APOYO.suma : 0;
  }
  return {nombraAlEstado, SHORTENERS, DR_OFFICIAL, TRUSTED_DOMAINS, SHARED_HOSTING_DOMAINS, SOLO_URL_DOMAINS, ESPACIOS_DE_EMPRESA, BRANDS, matchSufijo, esSufijoPublico, trustedDomainMatch, sharedHostingMatch, soloUrlHost, esOficialRD, dominioRegistrable, hostAUnicode, extractHost, isIpHost, esDominioValido, pareceCorreo, sanearUrl, ocultarTokens, listaTipos, runHeuristics, puntosPorAntiguedad, puntajeConApoyo};
});
