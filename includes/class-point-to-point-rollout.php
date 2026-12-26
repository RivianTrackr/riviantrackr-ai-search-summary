<?php
/**
 * Point to Point invite count, read once a day from Roamer's public tracker.
 *
 * @package RivianTrackr\AISearchSummary
 */

namespace RivianTrackr\AISearchSummary;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Keeps the "Who has it" numbers on the Point to Point page current.
 *
 * Once a day WP-Cron reads https://evroamer.com/p2p, takes the line
 * "384 of the 8,765 R2s and Gen 2 R1s on Roamer" and stores both numbers.
 * When they change, the pages that show them are purged from Cloudflare.
 * A failed read keeps the last good numbers.
 */
class PointToPointRollout {

	public const OPTION = 'riviantrackr_p2p_rollout';
	public const HOOK   = 'riviantrackr_p2p_rollout_refresh';
	public const URL    = 'https://evroamer.com/p2p';

	public function register(): void {
		add_action( self::HOOK, array( $this, 'refresh' ) );
		add_shortcode( 'riviantrackr_p2p_stat', array( $this, 'render_stat' ) );
		add_action( 'init', array( $this, 'schedule' ) );
	}

	public function schedule(): void {
		if ( ! wp_next_scheduled( self::HOOK ) ) {
			wp_schedule_event( time() + 5 * MINUTE_IN_SECONDS, 'daily', self::HOOK );
		}
	}

	public static function unschedule(): void {
		wp_clear_scheduled_hook( self::HOOK );
	}

	/**
	 * Stored numbers, or an empty array before the first good read.
	 *
	 * @return array{invited?:int,eligible?:int,fetched?:string,checked?:string,error?:string}
	 */
	public static function data(): array {
		$data = get_option( self::OPTION, array() );
		return is_array( $data ) ? $data : array();
	}

	/**
	 * Pull the two numbers out of the tracker page.
	 *
	 * @return array{invited:int,eligible:int}|null
	 */
	public static function parse( string $html ): ?array {
		$text = preg_replace( '#<script\b[^>]*>.*?</script>|<style\b[^>]*>.*?</style>#is', ' ', $html );
		$text = html_entity_decode( wp_strip_all_tags( (string) $text ), ENT_QUOTES, 'UTF-8' );
		$text = (string) preg_replace( '/\s+/u', ' ', $text );
		if ( ! preg_match( '/(\d[\d,]*) of the (\d[\d,]*) R2s and Gen 2 R1s on Roamer/', $text, $m ) ) {
			return null;
		}
		$invited  = (int) str_replace( ',', '', $m[1] );
		$eligible = (int) str_replace( ',', '', $m[2] );
		if ( $invited < 1 || $eligible < $invited ) {
			return null;
		}
		$out = array(
			'invited'  => $invited,
			'eligible' => $eligible,
		);
		if ( preg_match( '/(\d[\d,]*) have accepted and are enrolled/', $text, $e ) ) {
			$enrolled = (int) str_replace( ',', '', $e[1] );
			if ( $enrolled <= $invited ) {
				$out['enrolled'] = $enrolled;
			}
		}
		return $out;
	}

	/**
	 * Add today's counts to the daily history, newest last, at most 180 days.
	 *
	 * @param array  $history Date (Y-m-d) => [invited, enrolled].
	 * @param string $day     Y-m-d.
	 * @param array  $parsed  From parse().
	 */
	public static function add_history( array $history, string $day, array $parsed ): array {
		$history[ $day ] = array( (int) $parsed['invited'], (int) ( $parsed['enrolled'] ?? 0 ) );
		ksort( $history );
		return array_slice( $history, -180, null, true );
	}

	public function refresh(): void {
		$data            = self::data();
		$data['checked'] = gmdate( 'Y-m-d H:i:s' );

		$response = wp_safe_remote_get(
			self::URL,
			array(
				'timeout'    => 15,
				'user-agent' => 'RivianTrackr/' . ( defined( 'RIVIANTRACKR_VERSION' ) ? RIVIANTRACKR_VERSION : '2' ) . ' (+https://riviantrackr.com/point-to-point/)',
			)
		);
		$code   = is_wp_error( $response ) ? 0 : (int) wp_remote_retrieve_response_code( $response );
		$parsed = 200 === $code ? self::parse( (string) wp_remote_retrieve_body( $response ) ) : null;

		if ( ! $parsed ) {
			$data['error'] = is_wp_error( $response ) ? $response->get_error_message() : ( 200 === $code ? 'The invite line was not on the page.' : 'HTTP ' . $code );
			update_option( self::OPTION, $data, false );
			return;
		}

		$changed          = ( $data['invited'] ?? 0 ) !== $parsed['invited'] || ( $data['eligible'] ?? 0 ) !== $parsed['eligible'];
		$data             = array_merge( $data, $parsed );
		$data['history']  = self::add_history( isset( $data['history'] ) && is_array( $data['history'] ) ? $data['history'] : array(), wp_date( 'Y-m-d' ), $parsed );
		$data['fetched']  = $data['checked'];
		$data['error']    = '';
		update_option( self::OPTION, $data, false );

		if ( $changed ) {
			$this->purge_pages();
		}
	}

	/**
	 * Purge every published page that shows the numbers.
	 */
	private function purge_pages(): void {
		if ( ! class_exists( '\CF\WordPress\Hooks' ) ) {
			return;
		}
		global $wpdb;
		$ids = $wpdb->get_col( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
			$wpdb->prepare(
				"SELECT ID FROM {$wpdb->posts} WHERE post_status = 'publish' AND post_content LIKE %s",
				'%' . $wpdb->esc_like( '[riviantrackr_p2p_stat' ) . '%'
			)
		);
		if ( $ids ) {
			( new \CF\WordPress\Hooks() )->purgeCacheByRelevantURLs( array_map( 'intval', $ids ) );
		}
	}

	/**
	 * [riviantrackr_p2p_stat name="invited|eligible|updated" fallback="384"]
	 *
	 * @param array|string $atts Shortcode attributes.
	 */
	public function render_stat( $atts ): string {
		$atts = shortcode_atts(
			array(
				'name'     => 'invited',
				'fallback' => '',
			),
			$atts,
			'riviantrackr_p2p_stat'
		);
		$data = self::data();

		if ( 'updated' === $atts['name'] ) {
			if ( empty( $data['fetched'] ) ) {
				return esc_html( $atts['fallback'] );
			}
			return esc_html( wp_date( 'M j, Y', (int) strtotime( $data['fetched'] . ' UTC' ) ) );
		}

		$key = 'eligible' === $atts['name'] ? 'eligible' : 'invited';
		if ( empty( $data[ $key ] ) ) {
			return esc_html( $atts['fallback'] );
		}
		return esc_html( number_format_i18n( (int) $data[ $key ] ) );
	}
}
