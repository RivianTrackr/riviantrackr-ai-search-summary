# RivianTrackr AI Search Summary

[![Version](https://img.shields.io/badge/version-2.2.0-blue.svg)](https://github.com/RivianTrackr/riviantrackr-ai-search-summary)
[![WordPress](https://img.shields.io/badge/WordPress-6.9%2B-blue.svg)](https://wordpress.org/)
[![PHP](https://img.shields.io/badge/PHP-8.4%2B-purple.svg)](https://php.net/)
[![License](https://img.shields.io/badge/license-GPL--2.0%2B-green.svg)](https://www.gnu.org/licenses/gpl-2.0.html)

A powerful WordPress plugin that adds AI-powered summaries to your search results using Anthropic Claude. Enhance your site's search experience with intelligent, contextual summaries that help users find what they're looking for faster.

## Features

### Core AI Functionality

- **AI-Powered Search Summaries** - Generate intelligent summaries from matching posts using Anthropic Claude
- **Multiple Model Support** - Choose from the live Anthropic model list (Claude Haiku, Sonnet, and Opus families)
- **Non-Blocking Search** - AI summaries load asynchronously without delaying normal search results
- **Smart Content Processing** - Automatic text truncation and HTML stripping for optimal API usage
- **Collapsible Sources** - Display the articles used to generate the summary with expandable source list

### Performance & Caching

- **Multi-Tier Caching** - Server-side transient cache + browser session cache for optimal performance
- **Configurable Cache TTL** - Set cache duration from 1 minute to 24 hours
- **Cache Management** - Manual cache clear button and automatic namespace-based invalidation
- **Smart API Usage** - Automatically skips AI calls when no matching posts exist (saves costs)

### Analytics Dashboard

- **Comprehensive Analytics** - Track daily statistics, success rates, and cache performance
- **Top Search Queries** - See what users are searching for most
- **Error Tracking** - Monitor and analyze API errors
- **CSV Export** - Export logs, daily stats, and feedback data for external analysis
- **WordPress Dashboard Widget** - Quick stats overview right on your dashboard

### Rate Limiting & Security

- **IP-Based Rate Limiting** - Configurable requests per minute per IP address
- **Global AI Rate Limiting** - Control maximum AI calls per minute
- **Bot Detection** - Automatically skip AI processing for known bots
- **Security Headers** - X-Content-Type-Options, X-Frame-Options, Referrer-Policy, X-XSS-Protection and a Content Security Policy on plugin admin pages
- **Secure API Key Storage** - Store API key via wp-config.php constant (recommended)

### Widgets & Shortcodes

- **Trending Searches Widget** - Display popular search terms in your sidebar
- **`[riviantrackr_trending]` Shortcode** - Embed trending searches anywhere on your site
  - Configurable limit, title, subtitle, colors, and time period
  - Example: `[riviantrackr_trending limit="5" title="Popular Searches" time_period="24" time_unit="hours"]`

### Customization

- **Color Theming** - Customize background, text, accent, and border colors
- **Custom CSS Editor** - Add your own styles with syntax highlighting
- **Provider Badge** - Optional "Powered by Claude" text badge (no logo; see Anthropic's trademark guidelines)
- **Feedback Buttons** - Optional thumbs up/down for user feedback on summaries
- **Sources Display** - Toggle visibility of source articles

### Data Management

- **Automatic Log Purging** - Configurable retention period (7-365 days) with scheduled cleanup
- **GDPR-Friendly** - No user identification stored, IP hashing for feedback
- **Database Optimization** - Efficient queries with proper indexing

## Requirements

- WordPress 6.9 or higher
- PHP 8.4 or higher
- MySQL 5.6 or higher
- Anthropic API account

## Installation

1. Upload the plugin folder to `/wp-content/plugins/`
2. Activate the plugin in WordPress admin
3. Go to **RivianTrackr AI Search Summary → Settings** and add your Anthropic API key
4. Enable RivianTrackr AI Search Summary
5. Configure settings as needed

## Configuration

### API Key (Recommended: Secure Method)

Add to your `wp-config.php` for maximum security:

```php
define( 'RIVIANTRACKR_ANTHROPIC_API_KEY', 'sk-ant-your-api-key-here' );
```

**Benefits:**
- API key not stored in database (protected from SQL injection/database leaks)
- Key not visible in WordPress admin (protected from admin account compromise)
- Easier to manage across environments (staging/production)

**Behind a proxy or CDN (Cloudflare, load balancer):** rate limiting is per visitor IP. If your server only sees the proxy's address, define the header that carries the real client IP so every visitor is not throttled as one:

```php
define( 'RIVIANTRACKR_TRUSTED_PROXY_HEADER', 'CF-Connecting-IP' );
```

**Using environment variables:**

```php
define( 'RIVIANTRACKR_ANTHROPIC_API_KEY', getenv('ANTHROPIC_API_KEY') );
```

### Settings Overview

Navigate to **WP Admin → RivianTrackr AI Search Summary → Settings** to configure:

| Section | Options |
|---------|---------|
| **Getting Started** | Enable/Disable, Anthropic API Key, API Key Validation |
| **Site Configuration** | Site Name, Site Description, Badge/Sources/Feedback visibility, Max Sources Displayed |
| **AI Configuration** | Model selection, Reasoning Effort, Context Size, Content Length Per Post, Post Types, Max Response Tokens |
| **Performance** | Cache TTL, Manual cache clear, Request Timeout, Max Calls Per Minute |
| **Appearance** | Background, Text, Accent, Border colors, Custom CSS |
| **Advanced** | Spam Blocklist, Relevance Keywords, Preserve Data on Uninstall |
| **Log Management** | Auto-purge toggle, Retention days (7-365) |

## REST API Endpoints

The plugin provides REST API endpoints under `/wp-json/riviantrackr/v1/`:

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/summary` | GET | Get AI summary for a search query (param: `q`) |
| `/log-session-hit` | POST | Log frontend session cache hits |
| `/feedback` | POST | Submit user feedback on summary quality |
| `/p2p/token` | GET | Fresh bot-check token for the Point to Point box (never cached) |
| `/p2p/ask` | GET | Point to Point answer for one question (params: `q`, `bt`, `bts`, `hp`) |

## Shortcode Reference

### `[riviantrackr_trending]`

Display trending search queries anywhere on your site.

**Attributes:**

| Attribute | Default | Description |
|-----------|---------|-------------|
| `limit` | 5 | Number of searches to show (1-20) |
| `title` | "Trending Searches" | Heading text |
| `subtitle` | "" | Subheading text |
| `color` | "" | Background color (hex) |
| `font_color` | "" | Text color (hex) |
| `time_period` | 24 | Time period value |
| `time_unit` | "hours" | "hours" or "days" |

**Example:**

```
[riviantrackr_trending limit="10" title="What People Are Searching" time_period="7" time_unit="days" color="#f5f5f5"]
```

### `[riviantrackr_p2p_ask]`

The Point to Point question box. Answers come only from `data/p2p-sources.json` (timestamped notes from the drive videos) and published `post` and `news` items with "Point to Point" in the title. Add other posts with the `riviantrackr_p2p_post_ids` filter. Each answer is a verdict, a short answer in Jose's voice and up to four sources that link to the moment in a video. Visitor questions are listed under AI search → Point to Point.

```
[riviantrackr_p2p_ask title="Ask about Point to Point" examples="Can Point to Point park?|Does it handle roundabouts?"]
```

To add a video: put it in `tools/p2p/videos.json`, run `~/Developer/youtube-autopilot/.venv/bin/python tools/p2p/build_sources.py` on the Mac (reads the transcript from youtube-autopilot's work folder, API key from the same Keychain item), check the new notes, then upload `data/p2p-sources.json` to `wp-content/uploads/riviantrackr-p2p/` or ship it in a release. The `riviantrackr_p2p_sources_path` filter points at another file.

### `[riviantrackr_p2p_news]`

Newest Point to Point articles and videos, newest first. `count` is 1 to 20 (default 6).

Rows look like the site's story archives: photo (YouTube thumbnail for videos), title, two-line excerpt, category and date.

### `[riviantrackr_p2p_stat]`

The Point to Point invite count from Roamer's public tracker (https://evroamer.com/p2p), read once a day by WP-Cron (`riviantrackr_p2p_rollout_refresh`) and stored in the `riviantrackr_p2p_rollout` option. `name` is `invited`, `eligible` or `updated` (date of the last good read). `fallback` is shown until the first read. A failed read keeps the last numbers. When the numbers change, the pages that use the shortcode are purged from Cloudflare.

```
[riviantrackr_p2p_stat name="invited" fallback="384"] invited
```

### Box in Point to Point articles

Every post with "Point to Point" in the title gets a small callout after its first paragraph with a question field. It sends the visitor to the hub page with `?ask=<question>`, and the box there asks it on load. Change the hub with the `riviantrackr_p2p_hub_url` filter.

### `wp riviantrackr p2p-questions`

Prints the Point to Point questions no video or article answers yet (verdict `not_covered`), one per line, oldest first. Off-topic questions (`off_topic`) are left out. `--since=YYYY-MM-DD` keeps only questions first asked on or after that date.

## Hooks & Filters

The plugin integrates with WordPress through standard hooks:

- `loop_start` - Injects AI summary placeholder
- `template_redirect` - Logs no-results searches and marks search pages `DONOTCACHEPAGE` (the bot challenge token expires after 10 minutes, so search result pages must not be page-cached)
- `rest_api_init` - Registers REST API endpoints
- `widgets_init` - Registers trending widget
- `riviantrackr_daily_log_purge` - Scheduled log cleanup
- `riviantrackr_p2p_rollout_refresh` - Daily Point to Point invite count read

## Database Tables

The plugin creates two custom tables:

- `wp_riviantrackr_logs` - Stores search events, AI responses, timing, and errors
- `wp_riviantrackr_feedback` - Stores user feedback with IP hashing

## Documentation

- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## Support

- [Report Issues](https://github.com/RivianTrackr/riviantrackr-ai-search-summary/issues)
- [Discussions](https://github.com/RivianTrackr/riviantrackr-ai-search-summary/discussions)

## License

GPL v2 or later - see [LICENSE](LICENSE) for details.

---

Made with care for the WordPress community.
