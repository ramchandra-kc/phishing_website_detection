# Author: Ramchandra K C (S390550)
# Institution: Charles Darwin University, Sydney Campus
# MIT PRT565 Assessment 2 - Phishing Website Detection Feature Extraction

import re
import tldextract
from urllib.parse import urlparse

# length_url (length of the URL string)
def length_url(url):
    return len(url)

# length_hostname (length of the hostname/domain)
def length_hostname(url):
    return len(urlparse(url).hostname or "")

# ip (whether the hostname is an IP address)
def ip(url):
    host = urlparse(url).hostname or ""
    return 1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host) else 0

# nb_dots (number of dots in the URL)
def nb_dots(url):
    return url.count('.')

# nb_hyphens (number of hyphens in the URL)
def nb_hyphens(url):
    return url.count('-')

# nb_at (number of '@' symbols)
def nb_at(url):
    return url.count('@')

# nb_qm (number of '?' symbols)
def nb_qm(url):
    return url.count('?')

# nb_and (number of '&' symbols)
def nb_and(url):
    return url.count('&')

# nb_or (number of '|' symbols)
def nb_or(url):
    return url.count('|')

# nb_eq (number of '=' symbols)
def nb_eq(url):
    return url.count('=')

# nb_underscore (number of '_' symbols)
def nb_underscore(url):
    return url.count('_')

# nb_tilde (number of '~' symbols)
def nb_tilde(url):
    return url.count('~')

# nb_percent (number of '%' symbols)
def nb_percent(url):
    return url.count('%')

# nb_slash (number of '/' symbols)
def nb_slash(url):
    return url.count('/')

# nb_star (number of '*' symbols)
def nb_star(url):
    return url.count('*')

# nb_colon (number of ':' symbols)
def nb_colon(url):
    return url.count(':')

# nb_comma (number of ',' symbols)
def nb_comma(url):
    return url.count(',')

# nb_semicolumn (number of ';' symbols)
def nb_semicolumn(url):
    return url.count(';')

# nb_dollar (number of '$' symbols)
def nb_dollar(url):
    return url.count('$')

# nb_space (number of spaces)
def nb_space(url):
    return url.count(' ')

# nb_www (number of 'www' occurrences)
def nb_www(url):
    return url.lower().count('www')

# nb_com (number of '.com' occurrences)
def nb_com(url):
    return url.lower().count('.com')

# nb_dslash (number of '//' occurrences)
def nb_dslash(url):
    return url.count('//')

# http_in_path (whether 'http' appears in the path)
def http_in_path(url):
    path = urlparse(url).path
    return int('http' in path)

# https_token (whether 'https' appears in the URL but not as the scheme)
def https_token(url):
    parsed = urlparse(url)
    return int('https' in parsed.netloc or 'https' in parsed.path)

# ratio_digits_url (ratio of digits to total characters in the URL)
def ratio_digits_url(url):
    digits = sum(c.isdigit() for c in url)
    return digits / len(url) if len(url) > 0 else 0

# ratio_digits_host (ratio of digits to total characters in the hostname)
def ratio_digits_host(url):
    host = urlparse(url).hostname or ""
    digits = sum(c.isdigit() for c in host)
    return digits / len(host) if len(host) > 0 else 0

# punycode (whether the hostname uses punycode)
def punycode(url):
    host = urlparse(url).hostname or ""
    return int(host.startswith('xn--'))

# port (port number if specified)
def port(url):
    return urlparse(url).port or 0

# tld_in_path (whether the TLD appears in the path)
def tld_in_path(url):
    ext = tldextract.extract(url)
    return int(ext.suffix in urlparse(url).path)

# tld_in_subdomain (whether the TLD appears in the subdomain)
def tld_in_subdomain(url):
    ext = tldextract.extract(url)
    return int(ext.suffix in ext.subdomain)

# abnormal_subdomain (unusual subdomain patterns, e.g., many subdomains)
def abnormal_subdomain(url):
    ext = tldextract.extract(url)
    return int(len(ext.subdomain.split('.')) > 2)

# nb_subdomains (number of subdomains)
def nb_subdomains(url):
    ext = tldextract.extract(url)
    return len([s for s in ext.subdomain.split('.') if s])

# prefix_suffix (presence of '-' in the domain)
def prefix_suffix(url):
    ext = tldextract.extract(url)
    return int('-' in ext.domain)

# path_extension (file extension in the path, if any)
def path_extension(url):
    path = urlparse(url).path
    return int('.' in path and path.split('.')[-1] != '')

# nb_redirection (number of redirections, can be estimated by '//' in the path)
def nb_redirection(url):
    return url.count('//') - 1  # subtract scheme

# length_words_raw (length of words in the URL split by delimiters)
def length_words_raw(url):
    words = re.split(r'\W+', url)
    return sum(len(w) for w in words if w)

# char_repeat (repeated characters in the URL)
def char_repeat(url):
    return int(any(url.count(c*2) > 0 for c in set(url)))

# shortest_words_raw (length of the shortest word in the URL)
def shortest_words_raw(url):
    words = [w for w in re.split(r'\W+', url) if w]
    return min(map(len, words)) if words else 0

# shortest_word_host (length of the shortest word in the hostname)
def shortest_word_host(url):
    host = urlparse(url).hostname or ""
    words = [w for w in host.split('.') if w]
    return min(map(len, words)) if words else 0

# shortest_word_path (length of the shortest word in the path)
def shortest_word_path(url):
    path = urlparse(url).path
    words = [w for w in path.split('/') if w]
    return min(map(len, words)) if words else 0

# longest_words_raw (length of the longest word in the URL)
def longest_words_raw(url):
    words = [w for w in re.split(r'\W+', url) if w]
    return max(map(len, words)) if words else 0

# longest_word_host (length of the longest word in the hostname)
def longest_word_host(url):
    host = urlparse(url).hostname or ""
    words = [w for w in host.split('.') if w]
    return max(map(len, words)) if words else 0

# longest_word_path (length of the longest word in the path)
def longest_word_path(url):
    path = urlparse(url).path
    words = [w for w in path.split('/') if w]
    return max(map(len, words)) if words else 0

# avg_words_raw (average word length in the URL)
def avg_words_raw(url):
    words = [w for w in re.split(r'\W+', url) if w]
    return sum(map(len, words))/len(words) if words else 0

# avg_word_host (average word length in the hostname)
def avg_word_host(url):
    host = urlparse(url).hostname or ""
    words = [w for w in host.split('.') if w]
    return sum(map(len, words))/len(words) if words else 0

# avg_word_path (average word length in the path)
def avg_word_path(url):
    path = urlparse(url).path
    words = [w for w in path.split('/') if w]
    return sum(map(len, words))/len(words) if words else 0

# Features from the web page content:

# --- Web page content-based features ---
import requests
from bs4 import BeautifulSoup
import socket
import whois
import datetime

def get_soup(url):
    try:
        resp = requests.get(url, timeout=5)
        resp.raise_for_status()
        return BeautifulSoup(resp.text, 'html.parser')
    except Exception:
        return None

# Returns the number of hyperlinks in the page
def nb_hyperlinks(soup):
    if not soup:
        return 0
    return len(soup.find_all('a'))

# Returns the ratio of internal hyperlinks
def ratio_intHyperlinks(soup, domain):
    if not soup:
        return 0
    links = soup.find_all('a', href=True)
    if not links:
        return 0
    int_links = [a for a in links if domain in a['href'] or a['href'].startswith('/')]
    return len(int_links) / len(links)

# ratio_extHyperlinks (ratio of external hyperlinks)
def ratio_extHyperlinks(soup, domain):
    if not soup:
        return 0
    links = soup.find_all('a', href=True)
    if not links:
        return 0
    ext_links = [a for a in links if a['href'].startswith('http') and domain not in a['href']]
    return len(ext_links) / len(links)



# Returns the ratio of null hyperlinks
def ratio_nullHyperlinks(soup):
    if not soup:
        return 0
    links = soup.find_all('a', href=True)
    if not links:
        return 0
    null_links = [a for a in links if a['href'] in ('#', '', 'javascript:void(0);')]
    return len(null_links) / len(links)

# Returns the number of external CSS files
def nb_extCSS(soup, domain):
    if not soup:
        return 0
    links = soup.find_all('link', rel='stylesheet', href=True)
    ext_css = [l for l in links if l['href'].startswith('http') and domain not in l['href']]
    return len(ext_css)

# Returns 1 if a login form is present, else 0
def login_form(soup):
    if not soup:
        return 0
    forms = soup.find_all('form')
    for form in forms:
        if form.find('input', {'type': 'password'}):
            return 1
    return 0

# Returns 1 if favicon is external, else 0
def external_favicon(soup, domain):
    if not soup:
        return 0
    icons = soup.find_all('link', rel=lambda x: x and 'icon' in x, href=True)
    for icon in icons:
        href = icon['href']
        if href.startswith('http') and domain not in href:
            return 1
    return 0

# Returns the number of meta, script, and link tags
def links_in_tags(soup):
    if not soup:
        return 0
    count = 0
    for tag in ['meta', 'script', 'link']:
        count += len(soup.find_all(tag))
    return count

# Returns 1 if a form submits to email, else 0
def submit_email(soup):
    if not soup:
        return 0
    forms = soup.find_all('form', action=True)
    for form in forms:
        if 'mailto:' in form['action']:
            return 1
    return 0

# Returns the ratio of internal media (img) links
def ratio_intMedia(soup, domain):
    if not soup:
        return 0
    imgs = soup.find_all('img', src=True)
    if not imgs:
        return 0
    int_imgs = [img for img in imgs if domain in img['src'] or img['src'].startswith('/')]
    return len(int_imgs) / len(imgs)

# Returns the ratio of external media (img) links
def ratio_extMedia(soup, domain):
    if not soup:
        return 0
    imgs = soup.find_all('img', src=True)
    if not imgs:
        return 0
    ext_imgs = [img for img in imgs if img['src'].startswith('http') and domain not in img['src']]
    return len(ext_imgs) / len(imgs)

# Returns 1 if form handler is suspicious, else 0
def sfh(soup):
    if not soup:
        return 0
    forms = soup.find_all('form', action=True)
    for form in forms:
        action = form['action'].strip().lower()
        if action == '' or action == 'about:blank':
            return 1
    return 0

# Returns 1 if an iframe is present, else 0
def iframe(soup):
    if not soup:
        return 0
    return int(bool(soup.find('iframe')))

# Returns 1 if a popup window is present, else 0
def popup_window(soup):
    if not soup:
        return 0
    scripts = soup.find_all('script')
    for script in scripts:
        if script.string and 'window.open' in script.string:
            return 1
    return 0

# Returns the ratio of safe anchors
def safe_anchor(soup):
    if not soup:
        return 0
    anchors = soup.find_all('a', href=True)
    safe = [a for a in anchors if a['href'].startswith('#') or a['href'] == '' or 'javascript:void(0)' in a['href']]
    return len(safe) / len(anchors) if anchors else 0

# Returns 1 if onmouseover event is present, else 0
def onmouseover(soup):
    if not soup:
        return 0
    tags = soup.find_all(onmouseover=True)
    return int(len(tags) > 0)

# Returns 1 if right click is disabled, else 0
def right_clic(soup):
    if not soup:
        return 0
    scripts = soup.find_all('script')
    for script in scripts:
        if script.string and 'event.button==2' in script.string:
            return 1
    return 0

# Returns 1 if the page title is empty, else 0
def empty_title(soup):
    if not soup:
        return 1
    title = soup.title.string if soup.title else ''
    return int(title.strip() == '')

# Returns 1 if domain is in the title, else 0
def domain_in_title(soup, domain):
    if not soup:
        return 0
    title = soup.title.string.lower() if soup.title and soup.title.string else ''
    return int(domain.lower() in title)

# Returns 1 if copyright and domain are in the text, else 0
def domain_with_copyright(soup, domain):
    if not soup:
        return 0
    text = soup.get_text().lower()
    return int('copyright' in text and domain.lower() in text)

# Returns 1 if phishing hints are present, else 0
def phish_hints(soup):
    if not soup:
        return 0
    hints = ['verify your account', 'login to your account', 'update your information', 'confirm your identity']
    text = soup.get_text().lower()
    return int(any(hint in text for hint in hints))

# Returns 1 if brand is in subdomain, else 0
def brand_in_subdomain(url, brand):
    ext = tldextract.extract(url)
    return int(brand.lower() in ext.subdomain.lower())

# Returns 1 if brand is in path, else 0
def brand_in_path(url, brand):
    path = urlparse(url).path
    return int(brand.lower() in path.lower())



# Features from DNS/WHOIS/web reputation:

# Returns 1 if domain is registered in WHOIS, else 0
def whois_registered_domain(url):
    try:
        ext = tldextract.extract(url)
        domain = ext.registered_domain
        w = whois.whois(domain)
        return int(w.domain_name is not None)
    except Exception:
        return 0

# Returns the domain registration length in days
def domain_registration_length(url):
    try:
        ext = tldextract.extract(url)
        domain = ext.registered_domain
        w = whois.whois(domain)
        exp = w.expiration_date
        reg = w.creation_date
        if isinstance(exp, list):
            exp = exp[0]
        if isinstance(reg, list):
            reg = reg[0]
        if exp and reg:
            return (exp - reg).days
        return 0
    except Exception:
        return 0

# Returns the domain age in days
def domain_age(url):
    try:
        ext = tldextract.extract(url)
        domain = ext.registered_domain
        w = whois.whois(domain)
        reg = w.creation_date
        if isinstance(reg, list):
            reg = reg[0]
        if reg:
            return (datetime.datetime.now() - reg).days
        return 0
    except Exception:
        return 0

# Returns 1 if DNS record exists, else 0
def dns_record(url):
    try:
        ext = tldextract.extract(url)
        domain = ext.registered_domain
        socket.gethostbyname(domain)
        return 1
    except Exception:
        return 0

# Returns 1 if the URL is indexed by Google, else 0
def google_index(url):
    try:
        resp = requests.get(f"https://www.google.com/search?q=site:{url}", timeout=5, headers={"User-Agent": "Mozilla/5.0"})
        return int("did not match any documents" not in resp.text.lower())
    except Exception:
        return 0

# Returns 1 if the URL uses a shortening service, else 0
def shortening_service(url):
    shorteners = [
        'bit.ly', 'goo.gl', 'tinyurl.com', 'ow.ly', 't.co', 'bit.do', 'adf.ly', 'is.gd', 'cutt.ly', 'buff.ly'
    ]
    ext = tldextract.extract(url)
    domain = ext.registered_domain
    return int(domain in shorteners)

# Returns 1 if the TLD is suspicious, else 0
def suspecious_tld(url):
    suspicious_tlds = [
        'tk', 'ml', 'ga', 'cf', 'gq', 'work', 'zip', 'review', 'country', 'stream', 'download', 'xin'
    ]
    ext = tldextract.extract(url)
    return int(ext.suffix in suspicious_tlds)



# Extracts all features for a given URL
def extract_features(url, brand=None):
    features = {}
    features['length_url'] = length_url(url)
    features['length_hostname'] = length_hostname(url)
    features['ip'] = ip(url)
    features['nb_dots'] = nb_dots(url)
    features['nb_hyphens'] = nb_hyphens(url)
    features['nb_at'] = nb_at(url)
    features['nb_qm'] = nb_qm(url)
    features['nb_and'] = nb_and(url)
    features['nb_or'] = nb_or(url)
    features['nb_eq'] = nb_eq(url)
    features['nb_underscore'] = nb_underscore(url)
    features['nb_tilde'] = nb_tilde(url)
    features['nb_percent'] = nb_percent(url)
    features['nb_slash'] = nb_slash(url)
    features['nb_star'] = nb_star(url)
    features['nb_colon'] = nb_colon(url)
    features['nb_comma'] = nb_comma(url)
    features['nb_semicolumn'] = nb_semicolumn(url)
    features['nb_dollar'] = nb_dollar(url)
    features['nb_space'] = nb_space(url)
    features['nb_www'] = nb_www(url)
    features['nb_com'] = nb_com(url)
    features['nb_dslash'] = nb_dslash(url)
    features['http_in_path'] = http_in_path(url)
    features['https_token'] = https_token(url)
    features['ratio_digits_url'] = ratio_digits_url(url)
    features['ratio_digits_host'] = ratio_digits_host(url)
    features['punycode'] = punycode(url)
    features['port'] = port(url)
    features['tld_in_path'] = tld_in_path(url)
    features['tld_in_subdomain'] = tld_in_subdomain(url)
    features['abnormal_subdomain'] = abnormal_subdomain(url)
    features['nb_subdomains'] = nb_subdomains(url)
    features['prefix_suffix'] = prefix_suffix(url)
    features['path_extension'] = path_extension(url)
    features['nb_redirection'] = nb_redirection(url)
    features['length_words_raw'] = length_words_raw(url)
    features['char_repeat'] = char_repeat(url)
    features['shortest_words_raw'] = shortest_words_raw(url)
    features['shortest_word_host'] = shortest_word_host(url)
    features['shortest_word_path'] = shortest_word_path(url)
    features['longest_words_raw'] = longest_words_raw(url)
    features['longest_word_host'] = longest_word_host(url)
    features['longest_word_path'] = longest_word_path(url)
    features['avg_words_raw'] = avg_words_raw(url)
    features['avg_word_host'] = avg_word_host(url)
    features['avg_word_path'] = avg_word_path(url)
    
    # Web page content features
    soup = get_soup(url)
    ext = tldextract.extract(url)
    domain = ext.registered_domain
    features['nb_hyperlinks'] = nb_hyperlinks(soup)
    features['ratio_intHyperlinks'] = ratio_intHyperlinks(soup, domain)
    features['ratio_extHyperlinks'] = ratio_extHyperlinks(soup, domain)
    features['ratio_nullHyperlinks'] = ratio_nullHyperlinks(soup)
    features['nb_extCSS'] = nb_extCSS(soup, domain)
    features['login_form'] = login_form(soup)
    features['external_favicon'] = external_favicon(soup, domain)
    features['links_in_tags'] = links_in_tags(soup)
    features['submit_email'] = submit_email(soup)
    features['ratio_intMedia'] = ratio_intMedia(soup, domain)
    features['ratio_extMedia'] = ratio_extMedia(soup, domain)
    features['sfh'] = sfh(soup)
    features['iframe'] = iframe(soup)
    features['popup_window'] = popup_window(soup)
    features['safe_anchor'] = safe_anchor(soup)
    features['onmouseover'] = onmouseover(soup)
    features['right_clic'] = right_clic(soup)
    features['empty_title'] = empty_title(soup)
    features['domain_in_title'] = domain_in_title(soup, domain)
    features['domain_with_copyright'] = domain_with_copyright(soup, domain)
    features['phish_hints'] = phish_hints(soup)
    if brand:
        features['brand_in_subdomain'] = brand_in_subdomain(url, brand)
        features['brand_in_path'] = brand_in_path(url, brand)
    else:
        features['brand_in_subdomain'] = 0
        features['brand_in_path'] = 0
    # DNS/WHOIS features
    features['whois_registered_domain'] = whois_registered_domain(url)
    features['domain_registration_length'] = domain_registration_length(url)
    features['domain_age'] = domain_age(url)
    features['dns_record'] = dns_record(url)
    features['google_index'] = google_index(url)
    features['shortening_service'] = shortening_service(url)
    features['suspecious_tld'] = suspecious_tld(url)
    return features

# test function
# if __name__ == "__main__":
#     test_url = "http://www.crestonwood.com/router.php"
#     brand = "crestonwood"
#     features = extract_features(test_url, brand)
#     # print features as array
#     print("Extracted features:")
#     print([features[k] for k in features.keys()])
#     for k in features:
#         print(f"{k}: {features[k]}")