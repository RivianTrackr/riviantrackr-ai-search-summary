<?php
declare(strict_types=1);

namespace RivianTrackr\AISearchSummary;

use WP_Error;
use WP_REST_Request;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * The Point to Point question box and news list on the Point to Point page.
 *
 * Shortcodes:
 * - [riviantrackr_p2p_ask examples="Question one|Question two"] the question box.
 * - [riviantrackr_p2p_news count="6"] newest Point to Point articles and videos.
 *
 * REST (riviantrackr/v1):
 * - GET p2p/token  a fresh bot-check token, so the page itself can be cached.
 * - GET p2p/ask    the answer for one question, cached per question.
 *
 * Questions are kept (text, verdict, count, last asked) for the Point to
 * Point questions screen, where the not covered ones are the to-do list.
 */
class PointToPointBox {

	public const QUESTIONS_OPTION = 'riviantrackr_p2p_questions';
	private const MAX_QUESTIONS   = 300;
	private const MAX_LENGTH      = 300;

	/** @var \RivianTrackr_AI_Search_Summary */
	private $plugin;
	private ApiHandler $api;
	private CacheManager $cache;
	private RateLimiter $limiter;
	private PointToPoint $knowledge;
	private bool $assets_added = false;

	/**
	 * @param object       $plugin  Main plugin instance (options, key, permission check).
	 * @param ApiHandler   $api     API handler.
	 * @param CacheManager $cache   Cache manager.
	 * @param RateLimiter  $limiter Rate limiter.
	 */
	public function __construct( $plugin, ApiHandler $api, CacheManager $cache, RateLimiter $limiter ) {
		$this->plugin    = $plugin;
		$this->api       = $api;
		$this->cache     = $cache;
		$this->limiter   = $limiter;
		$this->knowledge = new PointToPoint();
	}

	public function register(): void {
		add_shortcode( 'riviantrackr_p2p_ask', array( $this, 'render_ask' ) );
		add_shortcode( 'riviantrackr_p2p_news', array( $this, 'render_news' ) );
		add_action( 'rest_api_init', array( $this, 'register_routes' ) );
		add_action( 'admin_menu', array( $this, 'add_admin_page' ), 20 );
		( new PointToPointRollout() )->register();
		add_action( 'wp_enqueue_scripts', array( $this, 'enqueue_article_box' ) );
		add_filter( 'the_content', array( $this, 'add_article_box' ), 20 );
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			\WP_CLI::add_command( 'riviantrackr p2p-questions', array( $this, 'cli_questions' ) );
		}
	}

	/* ---------------------------------------------------------
	 *  REST
	 * --------------------------------------------------------- */

	public function register_routes(): void {
		register_rest_route(
			'riviantrackr/v1',
			'/p2p/token',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'rest_token' ),
				'permission_callback' => '__return_true',
			)
		);

		register_rest_route(
			'riviantrackr/v1',
			'/p2p/ask',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'rest_ask' ),
				'permission_callback' => array( $this->plugin, 'rest_permission_check' ),
				'args'                => array(
					'q'   => array(
						'required'          => true,
						'sanitize_callback' => 'sanitize_text_field',
						'validate_callback' => array( $this, 'validate_question' ),
					),
					'bt'  => array(
						'required'          => false,
						'sanitize_callback' => 'sanitize_text_field',
					),
					'bts' => array(
						'required'          => false,
						'sanitize_callback' => 'absint',
					),
					'hp'  => array(
						'required'          => false,
						'sanitize_callback' => 'sanitize_text_field',
						'default'           => '',
					),
				),
			)
		);
	}

	/**
	 * @param mixed $value Question.
	 */
	public function validate_question( $value ): bool {
		if ( ! is_string( $value ) ) {
			return false;
		}
		$length = mb_strlen( trim( $value ), 'UTF-8' );
		if ( $length < 3 || $length > self::MAX_LENGTH ) {
			return false;
		}
		return ( new InputValidator() )->validate_search_query( $value, $this->plugin->get_options() );
	}

	public function rest_token() {
		$ts       = time();
		$response = rest_ensure_response(
			array(
				'bt'  => hash_hmac( 'sha256', (string) $ts, wp_salt( 'nonce' ) ),
				'bts' => $ts,
			)
		);
		$response->header( 'Cache-Control', 'no-store, max-age=0' );
		return $response;
	}

	public function rest_ask( WP_REST_Request $request ) {
		$question = trim( (string) $request->get_param( 'q' ) );
		$options  = $this->plugin->get_options();
		$key      = $this->plugin->get_active_api_key();

		if ( empty( $options['enable'] ) || '' === $key ) {
			return $this->error( 'not_configured', 'The question box is off right now.', 503 );
		}

		$videos   = $this->knowledge->videos();
		$articles = $this->knowledge->articles();
		$drives   = $this->knowledge->drives();
		$rollout  = PointToPointRollout::data();
		if ( empty( $videos ) && empty( $articles ) && empty( $drives ) ) {
			return $this->error( 'not_configured', 'The question box has nothing to answer from yet.', 503 );
		}

		$model     = (string) $options['model'];
		$cache_key = $this->cache->build_key( 'p2p', $model, 0, 0, PointToPoint::fingerprint( $videos, $articles, $drives, $rollout ) . '|' . md5( $this->api->build_p2p_system_prompt() ) . '|' . self::normalize( $question ) );
		$data      = $this->cache->get( $cache_key );

		if ( null === $data ) {
			$is_admin = current_user_can( 'manage_options' );
			if ( ! $is_admin && $this->limiter->is_duplicate_query( $this->limiter->get_client_ip(), 'p2p|' . $question ) ) {
				return $this->error( 'rate_limited', 'You just asked that. Give it a few minutes.', 429 );
			}
			$limit = isset( $options['max_calls_per_minute'] ) ? (int) $options['max_calls_per_minute'] : 0;
			if ( $this->limiter->is_ai_call_rate_limited( $limit ) ) {
				return $this->error( 'rate_limited', 'Lots of people are asking right now. Try again in a minute.', 429 );
			}

			$response = $this->api->call_anthropic_p2p( $key, $model, $question, PointToPoint::format_knowledge( $videos, $articles, $drives, $rollout ), $options );
			if ( isset( $response['error'] ) ) {
				return $this->error( 'api_error', 'I couldn\'t get an answer right now. Try again in a minute.', 502 );
			}
			$ai_error = '';
			$decoded  = $this->api->parse_ai_content( $response, $ai_error );
			$data     = is_array( $decoded ) ? PointToPoint::normalize_answer( $decoded, $videos, $articles, $drives, $rollout ) : null;
			if ( null === $data ) {
				return $this->error( 'api_error', 'I couldn\'t get an answer right now. Try again in a minute.', 502 );
			}
			$data['answered'] = wp_date( 'F j, Y' );
			$ttl              = isset( $options['cache_ttl'] ) ? (int) $options['cache_ttl'] : RIVIANTRACKR_DEFAULT_CACHE_TTL;
			$this->cache->set( $cache_key, $data, $ttl );
		}

		self::record_question( $question, (string) $data['verdict'] );

		$data['question'] = $question;
		return rest_ensure_response( $data );
	}

	private function error( string $code, string $message, int $status ): WP_Error {
		return new WP_Error( $code, $message, array( 'status' => $status ) );
	}

	/**
	 * Lowercase, single spaces, no trailing punctuation.
	 */
	public static function normalize( string $q ): string {
		$q = strtolower( trim( (string) preg_replace( '/\s+/', ' ', $q ) ) );
		return rtrim( $q, " ?.!" );
	}

	/**
	 * Keep a question for the questions screen.
	 */
	public static function record_question( string $question, string $verdict ): void {
		$list = get_option( self::QUESTIONS_OPTION, array() );
		$list = is_array( $list ) ? $list : array();
		$k    = substr( md5( self::normalize( $question ) ), 0, 12 );
		$row  = $list[ $k ] ?? array(
			'q'     => mb_substr( $question, 0, self::MAX_LENGTH ),
			'count' => 0,
			'first' => time(),
		);
		$row['count']++;
		$row['verdict'] = $verdict;
		$row['last']    = time();
		$list[ $k ]     = $row;

		if ( count( $list ) > self::MAX_QUESTIONS ) {
			uasort(
				$list,
				static function ( $a, $b ) {
					return $b['last'] <=> $a['last'];
				}
			);
			$list = array_slice( $list, 0, self::MAX_QUESTIONS, true );
		}
		update_option( self::QUESTIONS_OPTION, $list, false );
	}

	/* ---------------------------------------------------------
	 *  Shortcodes
	 * --------------------------------------------------------- */

	/* ---------------------------------------------------------
	 *  Box in Point to Point articles
	 * --------------------------------------------------------- */

	/**
	 * Whether the current single post (any type, news included) is a Point to Point article.
	 */
	private function is_p2p_article(): bool {
		if ( ! is_singular() || is_page() || is_feed() ) {
			return false;
		}
		$id = (int) get_queried_object_id();
		foreach ( $this->knowledge->articles() as $a ) {
			if ( (int) $a['id'] === $id ) {
				return true;
			}
		}
		return false;
	}

	public function enqueue_article_box(): void {
		if ( $this->is_p2p_article() ) {
			$base = plugin_dir_url( dirname( __DIR__ ) . '/riviantrackr-ai-search-summary.php' );
			wp_enqueue_style( 'riviantrackr-p2p', $base . 'assets/riviantrackr-p2p' . RIVIANTRACKR_ASSET_SUFFIX . '.css', array(), RIVIANTRACKR_VERSION );
		}
	}

	/**
	 * Put a short "ask about Point to Point" box after the first paragraph.
	 */
	public function add_article_box( $content ) {
		if ( ! in_the_loop() || ! is_main_query() || ! $this->is_p2p_article() ) {
			return $content;
		}
		$at = strpos( (string) $content, '</p>' );
		if ( false === $at ) {
			return $content;
		}
		$at += 4;
		return substr( $content, 0, $at ) . self::article_box_html( (string) apply_filters( 'riviantrackr_p2p_hub_url', home_url( '/point-to-point/' ) ) ) . substr( $content, $at );
	}

	public static function article_box_html( string $hub ): string {
		return '<aside class="rtp2p-promo" aria-labelledby="rtp2p-promo-l">'
			. '<p class="rtp2p-promo-l" id="rtp2p-promo-l">Ask anything about Point to Point</p>'
			. '<p class="rtp2p-promo-t">Get an answer from my drives and articles, with a link to the exact moment in the video.</p>'
			. '<form class="rtp2p-form" action="' . esc_url( $hub ) . '" method="get">'
			. '<div class="rtp2p-field"><label class="rtp2p-sr" for="rtp2p-promo-q">Your question</label>'
			. '<svg viewBox="0 0 512 512" fill="none" stroke="currentColor" stroke-width="64" stroke-linecap="round" aria-hidden="true" focusable="false"><circle cx="208" cy="208" r="176"></circle><path d="M337 337 480 480"></path></svg>'
			. '<input id="rtp2p-promo-q" name="ask" type="text" required minlength="3" maxlength="' . (int) self::MAX_LENGTH . '" autocomplete="off" enterkeyhint="search" placeholder="Does it stop for school buses?"></div>'
			. '<button class="rtp2p-btn" type="submit">Ask</button>'
			. '</form></aside>';
	}

	private function enqueue(): void {
		if ( $this->assets_added ) {
			return;
		}
		$this->assets_added = true;
		$base               = plugin_dir_url( dirname( __DIR__ ) . '/riviantrackr-ai-search-summary.php' );
		wp_enqueue_style( 'riviantrackr-p2p', $base . 'assets/riviantrackr-p2p' . RIVIANTRACKR_ASSET_SUFFIX . '.css', array(), RIVIANTRACKR_VERSION );
		wp_enqueue_script( 'riviantrackr-p2p', $base . 'assets/riviantrackr-p2p' . RIVIANTRACKR_ASSET_SUFFIX . '.js', array(), RIVIANTRACKR_VERSION, true );
		wp_localize_script(
			'riviantrackr-p2p',
			'RivianTrackrP2P',
			array(
				'ask'   => rest_url( 'riviantrackr/v1/p2p/ask' ),
				'token' => rest_url( 'riviantrackr/v1/p2p/token' ),
			)
		);
	}

	/**
	 * @param array|string $atts Shortcode attributes.
	 */
	public function render_ask( $atts ): string {
		$atts     = shortcode_atts(
			array(
				'title'    => 'Ask about Point to Point',
				'examples' => 'Does it slow down for speed bumps?|Can Point to Point park?|Does it pull over for ambulances?|Does it handle roundabouts?|Does it stop for school buses?',
			),
			$atts,
			'riviantrackr_p2p_ask'
		);
		$examples = array_filter( array_map( 'trim', explode( '|', (string) $atts['examples'] ) ) );
		$updated  = PointToPoint::last_updated( $this->knowledge->videos(), $this->knowledge->articles(), $this->knowledge->drives() );
		$this->enqueue();

		ob_start();
		?>
		<section class="rtp2p" aria-labelledby="rtp2p-h">
			<h2 id="rtp2p-h" class="rtp2p-h"><label for="rtp2p-q"><?php echo esc_html( $atts['title'] ); ?></label></h2>
			<div class="rtp2p-card">
				<div class="rtp2p-b">
					<form class="rtp2p-form" id="rtp2p-form" novalidate>
						<div class="rtp2p-field">
							<svg viewBox="0 0 512 512" fill="none" stroke="currentColor" stroke-width="64" stroke-linecap="round" aria-hidden="true" focusable="false"><circle cx="208" cy="208" r="176"></circle><path d="M337 337 480 480"></path></svg>
							<input id="rtp2p-q" name="q" type="text" maxlength="<?php echo (int) self::MAX_LENGTH; ?>" autocomplete="off" enterkeyhint="search" placeholder="Type your question" aria-describedby="rtp2p-note">
						</div>
						<div class="rtp2p-hp" aria-hidden="true"><label for="rtp2p-hp">Leave this empty</label><input id="rtp2p-hp" name="hp" type="text" tabindex="-1" autocomplete="off"></div>
						<button class="rtp2p-btn" type="submit">Ask</button>
					</form>
					<?php if ( $examples ) : ?>
						<div class="rtp2p-ex" role="group" aria-label="Example questions">
							<?php foreach ( $examples as $ex ) : ?>
								<button type="button" aria-pressed="false"><?php echo esc_html( $ex ); ?></button>
							<?php endforeach; ?>
						</div>
					<?php endif; ?>
				</div>
				<div class="rtp2p-b rtp2p-ans" id="rtp2p-ans" aria-live="polite" hidden></div>
				<div class="rtp2p-f">
					<p id="rtp2p-note">Claude writes each answer from my videos, drive notes and articles. Check the linked moment before you rely on it.<?php if ( '' !== $updated ) : ?> Last updated <time datetime="<?php echo esc_attr( $updated ); ?>"><?php echo esc_html( PointToPoint::full_date( $updated ) ); ?></time>.<?php endif; ?></p>
				</div>
			</div>
		</section>
		<?php
		return (string) ob_get_clean();
	}

	/**
	 * @param array|string $atts Shortcode attributes.
	 */
	public function render_news( $atts ): string {
		$atts  = shortcode_atts( array( 'count' => 6 ), $atts, 'riviantrackr_p2p_news' );
		$count = max( 1, min( 20, (int) $atts['count'] ) );
		$this->enqueue();

		$items = array();
		foreach ( $this->knowledge->articles() as $a ) {
			$items[] = array(
				'date'  => $a['date'],
				'title' => $a['title'],
				'url'   => $a['url'],
				'id'    => (int) $a['id'],
			);
		}
		foreach ( $this->knowledge->videos() as $v ) {
			$items[] = array(
				'date'  => $v['date'],
				'title' => $v['title'],
				'url'   => 'https://www.youtube.com/watch?v=' . rawurlencode( $v['id'] ),
				'video' => $v['id'],
				'kind'  => $v['kind'],
			);
		}
		usort(
			$items,
			static function ( $a, $b ) {
				return strcmp( $b['date'], $a['date'] );
			}
		);
		$items = array_slice( $items, 0, $count );
		if ( ! $items ) {
			return '';
		}

		ob_start();
		?>
		<ol class="rtp2p-news">
			<?php
			foreach ( $items as $it ) :
				if ( isset( $it['video'] ) ) {
					$label   = $it['kind'];
					$excerpt = '';
					$image   = '<img src="' . esc_url( 'https://i.ytimg.com/vi/' . rawurlencode( $it['video'] ) . '/hqdefault.jpg' ) . '" alt="" loading="lazy" decoding="async" width="480" height="360">';
				} else {
					$cats    = get_the_category( $it['id'] );
					$label   = $cats ? html_entity_decode( $cats[0]->name, ENT_QUOTES, 'UTF-8' ) : 'Article';
					$excerpt = wp_trim_words( get_the_excerpt( $it['id'] ), 26, '…' );
					$image   = get_the_post_thumbnail(
						$it['id'],
						'medium_large',
						array(
							'alt'     => '',
							'loading' => 'lazy',
							'sizes'   => '(max-width: 600px) 112px, 240px',
						)
					);
				}
				?>
				<li>
					<?php if ( $image ) : ?>
						<a class="rtp2p-news-img" href="<?php echo esc_url( $it['url'] ); ?>" tabindex="-1" aria-hidden="true"><?php echo $image; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></a>
					<?php endif; ?>
					<div class="rtp2p-news-body">
						<h3><a class="rtp2p-news-link" href="<?php echo esc_url( $it['url'] ); ?>"><?php echo esc_html( $it['title'] ); ?></a></h3>
						<?php if ( $excerpt ) : ?>
							<p class="rtp2p-news-ex"><?php echo esc_html( $excerpt ); ?></p>
						<?php endif; ?>
						<p class="rtp2p-news-meta"><span><?php echo esc_html( $label ); ?></span><time datetime="<?php echo esc_attr( $it['date'] ); ?>"><?php echo esc_html( wp_date( 'F j, Y', (int) strtotime( $it['date'] . ' 12:00:00' ) ) ); ?></time></p>
					</div>
				</li>
			<?php endforeach; ?>
		</ol>
		<?php
		return (string) ob_get_clean();
	}

	/* ---------------------------------------------------------
	 *  Admin
	 * --------------------------------------------------------- */

	/**
	 * Print the not covered questions, one per line.
	 *
	 * ## OPTIONS
	 *
	 * [--since=<date>]
	 * : Only questions first asked on or after this date (YYYY-MM-DD, site time zone).
	 *
	 * @param array $args  Positional args.
	 * @param array $assoc Named args.
	 */
	public function cli_questions( array $args, array $assoc ): void {
		$since = isset( $assoc['since'] ) ? strtotime( $assoc['since'] . ' 00:00:00 ' . wp_timezone_string() ) : 0;
		foreach ( self::not_covered( (int) $since ) as $q ) {
			\WP_CLI::line( $q );
		}
	}

	/**
	 * Not covered questions first asked at or after a time, oldest first.
	 *
	 * @param int $since Unix time.
	 * @return string[]
	 */
	public static function not_covered( int $since = 0 ): array {
		$list = get_option( self::QUESTIONS_OPTION, array() );
		$rows = array_filter(
			is_array( $list ) ? $list : array(),
			static fn( $r ) => 'not_covered' === ( $r['verdict'] ?? '' ) && (int) ( $r['first'] ?? 0 ) >= $since
		);
		uasort( $rows, static fn( $a, $b ) => (int) $a['first'] <=> (int) $b['first'] );
		return array_values( array_map( static fn( $r ) => (string) $r['q'], $rows ) );
	}

	public function add_admin_page(): void {
		add_submenu_page(
			'riviantrackr-settings',
			'Point to Point questions',
			'Point to Point',
			'manage_options',
			'riviantrackr-p2p-questions',
			array( $this, 'render_admin_page' )
		);
	}

	public function render_admin_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		if ( isset( $_POST['riviantrackr_p2p_clear'], $_POST['_wpnonce'] ) && wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ), 'riviantrackr_p2p_clear' ) ) {
			delete_option( self::QUESTIONS_OPTION );
		}

		$list      = get_option( self::QUESTIONS_OPTION, array() );
		$list      = is_array( $list ) ? array_values( $list ) : array();
		$all       = count( $list );
		$list      = array_values( array_filter( $list, static fn( $r ) => 'off_topic' !== ( $r['verdict'] ?? '' ) ) );
		$off_topic = $all - count( $list );
		usort(
			$list,
			static function ( $a, $b ) {
				$na = 'not_covered' === ( $a['verdict'] ?? '' );
				$nb = 'not_covered' === ( $b['verdict'] ?? '' );
				if ( $na !== $nb ) {
					return $na ? -1 : 1;
				}
				return ( $b['last'] ?? 0 ) <=> ( $a['last'] ?? 0 );
			}
		);
		$labels  = array(
			'yes'         => 'Yes',
			'sometimes'   => 'Sometimes',
			'no'          => 'No',
			'rivian_no'   => 'Rivian says no',
			'info'        => 'Explained',
			'not_covered' => 'Not covered',
		);
		$videos  = $this->knowledge->videos();
		$notes   = array_sum( array_map( static fn( $v ) => count( $v['notes'] ), $videos ) );
		$drives  = $this->knowledge->drives();
		$missing = count( array_filter( $list, static fn( $r ) => 'not_covered' === ( $r['verdict'] ?? '' ) ) );
		?>
		<div class="riviantrackr-settings-wrap">
			<div class="riviantrackr-header">
				<h1>Point to Point questions</h1>
				<p>What visitors ask the question box on the Point to Point page. Not covered ones come first: those are questions none of your videos or articles answer yet. Explained means the answer isn't a yes or no, like how it works or what it costs.<?php echo $off_topic ? ' ' . esc_html( number_format( $off_topic ) . ( 1 === $off_topic ? ' off-topic question is' : ' off-topic questions are' ) . ' left out.' ) : ''; ?></p>
			</div>
			<div class="riviantrackr-section">
				<div class="riviantrackr-section-header">
					<h2><?php echo esc_html( number_format( count( $list ) ) ); ?> questions, <?php echo esc_html( number_format( $missing ) ); ?> not covered</h2>
					<p>Answering from <?php echo esc_html( number_format( count( $videos ) ) ); ?> videos (<?php echo esc_html( number_format( $notes ) ); ?> notes), <?php echo esc_html( number_format( array_sum( array_map( static fn( $d ) => count( $d['notes'] ), $drives ) ) ) ); ?> drive notes and <?php echo esc_html( number_format( count( $this->knowledge->articles() ) ) ); ?> articles with Point to Point in the title. Notes file: <code><?php echo esc_html( $this->knowledge->sources_path() ); ?></code></p>
					<?php $rollout = PointToPointRollout::data(); ?>
					<p>Invite count from Roamer: <?php echo empty( $rollout['invited'] ) ? 'not read yet' : esc_html( number_format( (int) $rollout['invited'] ) . ' of ' . number_format( (int) ( $rollout['eligible'] ?? 0 ) ) . ', read ' . wp_date( 'M j, Y g:i a', (int) strtotime( $rollout['fetched'] . ' UTC' ) ) ); ?>. It's read once a day.<?php echo empty( $rollout['error'] ) ? '' : ' Last try failed: ' . esc_html( $rollout['error'] ); ?></p>
				</div>
				<div class="riviantrackr-section-content">
					<?php if ( ! $list ) : ?>
						<div class="riviantrackr-empty-message">No questions yet. They show up here once visitors use the box.</div>
					<?php else : ?>
						<div class="riviantrackr-table-wrapper">
							<table class="riviantrackr-table">
								<thead><tr><th>Question</th><th>Answer</th><th>Times asked</th><th>Last asked</th></tr></thead>
								<tbody>
									<?php foreach ( $list as $row ) : ?>
										<tr>
											<td class="riviantrackr-query-cell"><?php echo esc_html( (string) ( $row['q'] ?? '' ) ); ?></td>
											<td><?php echo esc_html( $labels[ $row['verdict'] ?? '' ] ?? '' ); ?></td>
											<td><?php echo esc_html( number_format( (int) ( $row['count'] ?? 0 ) ) ); ?></td>
											<td><?php echo esc_html( wp_date( 'M j, Y', (int) ( $row['last'] ?? 0 ) ) ); ?></td>
										</tr>
									<?php endforeach; ?>
								</tbody>
							</table>
						</div>
					<?php endif; ?>
				</div>
			</div>
			<?php if ( $list ) : ?>
				<form method="post" onsubmit="return confirm('Clear the question list?');">
					<?php wp_nonce_field( 'riviantrackr_p2p_clear' ); ?>
					<button type="submit" name="riviantrackr_p2p_clear" value="1" class="riviantrackr-button riviantrackr-button-secondary">Clear the list</button>
				</form>
			<?php endif; ?>
		</div>
		<?php
	}
}
