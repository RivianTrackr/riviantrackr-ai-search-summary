<?php
declare(strict_types=1);

namespace RivianTrackr\AISearchSummary;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Search gaps report: on-site searches that Google sends little or no traffic for.
 *
 * Reads the plugin's own search log and Google Search Console (read-only, as a
 * service account whose JSON key path is set in wp-config.php), matches the two,
 * and caches the result for a day. The key never goes in the database.
 */
class SearchGaps {

	const TRANSIENT       = 'riviantrackr_search_gaps';
	const DAYS            = 28;
	const MIN_SEARCHES    = 2;
	const MAX_ROWS        = 100;
	const GSC_ROW_LIMIT   = 25000;
	const PAGE_ONE_CUTOFF = 10.0;

	/**
	 * Whether a readable key file is configured.
	 */
	public static function is_configured(): bool {
		return defined( 'RIVIANTRACKR_GSC_KEY_FILE' )
			&& is_string( RIVIANTRACKR_GSC_KEY_FILE )
			&& '' !== RIVIANTRACKR_GSC_KEY_FILE
			&& is_readable( RIVIANTRACKR_GSC_KEY_FILE );
	}

	/**
	 * Search Console property, from RIVIANTRACKR_GSC_SITE or the site's domain.
	 */
	public static function property(): string {
		if ( defined( 'RIVIANTRACKR_GSC_SITE' ) && is_string( RIVIANTRACKR_GSC_SITE ) && '' !== RIVIANTRACKR_GSC_SITE ) {
			return RIVIANTRACKR_GSC_SITE;
		}
		$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		return 'sc-domain:' . preg_replace( '/^www\./', '', $host );
	}

	/**
	 * Lowercase, decode entities, collapse whitespace.
	 */
	public static function normalize( string $query ): string {
		$query = html_entity_decode( $query, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
		$query = function_exists( 'mb_strtolower' ) ? mb_strtolower( $query, 'UTF-8' ) : strtolower( $query );
		$query = preg_replace( '/\s+/u', ' ', $query );
		return trim( (string) $query );
	}

	/**
	 * True for log entries that are not real searches (probes, injection attempts, long pastes).
	 */
	public static function is_noise( string $normalized ): bool {
		if ( '' === $normalized || mb_strlen( $normalized ) > 80 ) {
			return true;
		}
		return 1 !== preg_match( "/^[\p{L}\p{N}][\p{L}\p{N} .,'?&+\/-]*$/u", $normalized );
	}

	/**
	 * Match site searches to Search Console queries and keep the gaps.
	 *
	 * A Google query counts toward a site search when it contains the site search
	 * as a whole phrase ("lease" counts "r2 lease" and "rivian lease deals").
	 * A row is a gap when Google sent no clicks, or the average position is past page one.
	 *
	 * @param array<int, array{query:string, searches:int, results:int}>                     $site Site searches.
	 * @param array<int, array{query:string, clicks:int, impressions:int, position:float}> $gsc  Search Console rows.
	 * @param int                                                                            $limit Max rows.
	 * @return array<int, array<string, mixed>>
	 */
	public static function build_rows( array $site, array $gsc, int $limit = self::MAX_ROWS ): array {
		$padded = array();
		foreach ( $gsc as $i => $row ) {
			$padded[ $i ] = ' ' . self::normalize( (string) $row['query'] ) . ' ';
		}

		$out = array();
		foreach ( $site as $s ) {
			$needle      = ' ' . $s['query'] . ' ';
			$clicks      = 0;
			$impressions = 0;
			$weighted    = 0.0;
			$matches     = 0;

			foreach ( $padded as $i => $hay ) {
				if ( false === strpos( $hay, $needle ) ) {
					continue;
				}
				++$matches;
				$clicks      += (int) $gsc[ $i ]['clicks'];
				$impressions += (int) $gsc[ $i ]['impressions'];
				$weighted    += (float) $gsc[ $i ]['position'] * (int) $gsc[ $i ]['impressions'];
			}

			$position = $impressions > 0 ? round( $weighted / $impressions, 1 ) : null;

			if ( 0 === $impressions ) {
				$gap = 'not_in_google';
			} elseif ( $position > self::PAGE_ONE_CUTOFF ) {
				$gap = 'past_page_one';
			} elseif ( 0 === $clicks ) {
				$gap = 'no_clicks';
			} else {
				continue;
			}

			$out[] = array(
				'query'          => $s['query'],
				'searches'       => (int) $s['searches'],
				'results'        => (int) $s['results'],
				'google_queries' => $matches,
				'impressions'    => $impressions,
				'clicks'         => $clicks,
				'position'       => $position,
				'gap'            => $gap,
			);
		}

		usort(
			$out,
			static function ( $a, $b ) {
				return array( $b['searches'], $a['impressions'] ) <=> array( $a['searches'], $b['impressions'] );
			}
		);

		return array_slice( $out, 0, $limit );
	}

	/**
	 * The cached report, rebuilt when missing or when $refresh is true.
	 *
	 * @return array<string, mixed>|\WP_Error
	 */
	public function get_report( bool $refresh = false ) {
		if ( ! $refresh ) {
			$cached = get_transient( self::TRANSIENT );
			if ( is_array( $cached ) ) {
				return $cached;
			}
		}

		$site = $this->site_searches();

		$pacific = new \DateTimeZone( 'America/Los_Angeles' );
		$end     = ( new \DateTimeImmutable( 'now', $pacific ) )->modify( '-3 days' );
		$start   = $end->modify( '-' . ( self::DAYS - 1 ) . ' days' );

		$gsc = $this->gsc_queries( $start->format( 'Y-m-d' ), $end->format( 'Y-m-d' ) );
		if ( is_wp_error( $gsc ) ) {
			return $gsc;
		}

		$report = array(
			'generated'     => time(),
			'start'         => $start->format( 'Y-m-d' ),
			'end'           => $end->format( 'Y-m-d' ),
			'site_queries'  => count( $site ),
			'gsc_queries'   => count( $gsc ),
			'gsc_truncated' => count( $gsc ) >= self::GSC_ROW_LIMIT,
			'rows'          => self::build_rows( $site, $gsc ),
		);

		set_transient( self::TRANSIENT, $report, DAY_IN_SECONDS );
		return $report;
	}

	/**
	 * Site searches from the last DAYS days, grouped by normalized query.
	 *
	 * @return array<int, array{query:string, searches:int, results:int}>
	 */
	private function site_searches(): array {
		global $wpdb;
		$since = gmdate( 'Y-m-d H:i:s', time() - self::DAYS * DAY_IN_SECONDS );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT search_query, COUNT(*) AS searches, MAX(results_count) AS results
				 FROM %i WHERE created_at >= %s GROUP BY search_query',
				Analytics::get_logs_table_name(),
				$since
			)
		);

		$merged = array();
		foreach ( (array) $rows as $row ) {
			$q = self::normalize( (string) $row->search_query );
			if ( self::is_noise( $q ) ) {
				continue;
			}
			if ( ! isset( $merged[ $q ] ) ) {
				$merged[ $q ] = array( 'query' => $q, 'searches' => 0, 'results' => 0 );
			}
			$merged[ $q ]['searches'] += (int) $row->searches;
			$merged[ $q ]['results']   = max( $merged[ $q ]['results'], (int) $row->results );
		}

		return array_values(
			array_filter(
				$merged,
				static function ( $s ) {
					return $s['searches'] >= self::MIN_SEARCHES;
				}
			)
		);
	}

	/**
	 * Search Console rows grouped by query for the date range.
	 *
	 * @return array<int, array{query:string, clicks:int, impressions:int, position:float}>|\WP_Error
	 */
	private function gsc_queries( string $start, string $end ) {
		$token = $this->access_token();
		if ( is_wp_error( $token ) ) {
			return $token;
		}

		$url = 'https://searchconsole.googleapis.com/webmasters/v3/sites/'
			. rawurlencode( self::property() ) . '/searchAnalytics/query';

		$response = wp_remote_post(
			$url,
			array(
				'timeout' => 30,
				'headers' => array(
					'Authorization' => 'Bearer ' . $token,
					'Content-Type'  => 'application/json',
				),
				'body'    => wp_json_encode(
					array(
						'startDate'  => $start,
						'endDate'    => $end,
						'dimensions' => array( 'query' ),
						'type'       => 'web',
						'rowLimit'   => self::GSC_ROW_LIMIT,
					)
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			return $response;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		$body = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( 200 !== $code ) {
			$message = is_array( $body ) && isset( $body['error']['message'] ) ? (string) $body['error']['message'] : 'HTTP ' . $code;
			return new \WP_Error( 'riviantrackr_gsc', 'Search Console request failed: ' . $message );
		}

		$rows = array();
		foreach ( (array) ( $body['rows'] ?? array() ) as $row ) {
			$rows[] = array(
				'query'       => (string) ( $row['keys'][0] ?? '' ),
				'clicks'      => (int) ( $row['clicks'] ?? 0 ),
				'impressions' => (int) ( $row['impressions'] ?? 0 ),
				'position'    => (float) ( $row['position'] ?? 0 ),
			);
		}
		return $rows;
	}

	/**
	 * Short-lived read-only Google token for the service account. Not stored.
	 *
	 * @return string|\WP_Error
	 */
	private function access_token() {
		if ( ! self::is_configured() ) {
			return new \WP_Error( 'riviantrackr_gsc', 'The Search Console key file is not set or not readable.' );
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$key = json_decode( (string) file_get_contents( RIVIANTRACKR_GSC_KEY_FILE ), true );
		if ( ! is_array( $key ) || empty( $key['client_email'] ) || empty( $key['private_key'] ) ) {
			return new \WP_Error( 'riviantrackr_gsc', 'The Search Console key file is not a service account key.' );
		}

		$b64url = static function ( string $v ): string {
			return rtrim( strtr( base64_encode( $v ), '+/', '-_' ), '=' );
		};

		$now    = time();
		$header = $b64url( (string) wp_json_encode( array( 'alg' => 'RS256', 'typ' => 'JWT' ) ) );
		$claims = $b64url(
			(string) wp_json_encode(
				array(
					'iss'   => $key['client_email'],
					'scope' => 'https://www.googleapis.com/auth/webmasters.readonly',
					'aud'   => 'https://oauth2.googleapis.com/token',
					'iat'   => $now,
					'exp'   => $now + 3600,
				)
			)
		);

		$signature = '';
		if ( ! openssl_sign( $header . '.' . $claims, $signature, $key['private_key'], OPENSSL_ALGO_SHA256 ) ) {
			return new \WP_Error( 'riviantrackr_gsc', 'Could not sign the Google sign-in request.' );
		}

		$response = wp_remote_post(
			'https://oauth2.googleapis.com/token',
			array(
				'timeout' => 15,
				'body'    => array(
					'grant_type' => 'urn:ietf:params:oauth:grant-type:jwt-bearer',
					'assertion'  => $header . '.' . $claims . '.' . $b64url( $signature ),
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			return $response;
		}

		$body = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( empty( $body['access_token'] ) ) {
			$message = is_array( $body ) && isset( $body['error_description'] ) ? (string) $body['error_description'] : 'HTTP ' . wp_remote_retrieve_response_code( $response );
			return new \WP_Error( 'riviantrackr_gsc', 'Google sign-in failed: ' . $message );
		}

		return (string) $body['access_token'];
	}

	/**
	 * Admin page: Search gaps.
	 */
	public function render_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$refresh = isset( $_POST['riviantrackr_refresh_gaps'], $_POST['_wpnonce'] )
			&& wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ), 'riviantrackr_refresh_gaps' );

		$labels = array(
			'not_in_google' => array( 'Not in Google', 'error' ),
			'past_page_one' => array( 'Past page one', 'warning' ),
			'no_clicks'     => array( 'No clicks', 'warning' ),
		);
		?>
		<div class="riviantrackr-settings-wrap">
			<div class="riviantrackr-header">
				<h1>Search gaps</h1>
				<p>What visitors search for on the site that Google sends little or no traffic for. Each row is a site search from the last <?php echo (int) self::DAYS; ?> days, compared with every Google query that contains it.</p>
			</div>

			<?php if ( ! self::is_configured() ) : ?>
				<div class="riviantrackr-section">
					<div class="riviantrackr-section-header">
						<h2>Connect Search Console</h2>
					</div>
					<div class="riviantrackr-section-content">
						<p>Add the path to a Google service account key in wp-config.php. Keep the file outside the web root and readable by the web server only. The account needs read access to the property in Search Console.</p>
						<p><code>define( 'RIVIANTRACKR_GSC_KEY_FILE', '/path/to/key.json' );</code></p>
						<p>The property defaults to <code><?php echo esc_html( self::property() ); ?></code>. Set <code>RIVIANTRACKR_GSC_SITE</code> to use another one.</p>
					</div>
				</div>
			</div>
				<?php
				return;
			endif;

			$report = $this->get_report( $refresh );
			?>

			<?php if ( is_wp_error( $report ) ) : ?>
				<div class="riviantrackr-notice riviantrackr-notice-error"><?php echo esc_html( $report->get_error_message() ); ?></div>
			<?php else : ?>
				<div class="riviantrackr-section">
					<div class="riviantrackr-section-header">
						<h2><?php echo esc_html( number_format( count( $report['rows'] ) ) ); ?> gaps</h2>
						<p>
							Google data from <?php echo esc_html( $report['start'] ); ?> to <?php echo esc_html( $report['end'] ); ?> (it runs about 3 days behind).
							Checked <?php echo esc_html( number_format( (int) $report['site_queries'] ) ); ?> site searches against <?php echo esc_html( number_format( (int) $report['gsc_queries'] ) ); ?> Google queries.
							Updated <?php echo esc_html( human_time_diff( (int) $report['generated'] ) ); ?> ago.
						</p>
					</div>
					<div class="riviantrackr-section-content">
						<?php if ( ! empty( $report['gsc_truncated'] ) ) : ?>
							<p>Search Console returned its maximum of <?php echo esc_html( number_format( self::GSC_ROW_LIMIT ) ); ?> queries, so some rare queries are left out.</p>
						<?php endif; ?>

						<?php if ( empty( $report['rows'] ) ) : ?>
							<div class="riviantrackr-empty-message">No gaps found for searches made at least <?php echo (int) self::MIN_SEARCHES; ?> times.</div>
						<?php else : ?>
							<div class="riviantrackr-table-wrapper">
								<table class="riviantrackr-table">
									<thead>
										<tr>
											<th>Query</th>
											<th>Site searches</th>
											<th>Site results</th>
											<th>Google impressions</th>
											<th>Google clicks</th>
											<th>Avg position</th>
											<th>Gap</th>
										</tr>
									</thead>
									<tbody>
										<?php foreach ( $report['rows'] as $row ) : ?>
											<?php $label = $labels[ $row['gap'] ] ?? array( $row['gap'], 'warning' ); ?>
											<tr>
												<td class="riviantrackr-query-cell" title="<?php echo esc_attr( $row['query'] ); ?>"><?php echo esc_html( $row['query'] ); ?></td>
												<td><?php echo esc_html( number_format( $row['searches'] ) ); ?></td>
												<td><?php echo esc_html( number_format( $row['results'] ) ); ?></td>
												<td><?php echo esc_html( number_format( $row['impressions'] ) ); ?></td>
												<td><?php echo esc_html( number_format( $row['clicks'] ) ); ?></td>
												<td><?php echo null === $row['position'] ? '&ndash;' : esc_html( number_format( (float) $row['position'], 1 ) ); ?></td>
												<td><span class="riviantrackr-badge riviantrackr-badge-<?php echo esc_attr( $label[1] ); ?>"><?php echo esc_html( $label[0] ); ?></span></td>
											</tr>
										<?php endforeach; ?>
									</tbody>
								</table>
							</div>
						<?php endif; ?>
					</div>
				</div>
			<?php endif; ?>

			<form method="post">
				<?php wp_nonce_field( 'riviantrackr_refresh_gaps' ); ?>
				<button type="submit" name="riviantrackr_refresh_gaps" value="1" class="riviantrackr-button riviantrackr-button-secondary">Refresh now</button>
			</form>
		</div>
		<?php
	}
}
