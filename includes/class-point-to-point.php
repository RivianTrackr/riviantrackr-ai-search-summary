<?php
declare(strict_types=1);

namespace RivianTrackr\AISearchSummary;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * What the Point to Point question box answers from.
 *
 * Four kinds of source: timestamped notes from Jose's Point to Point videos
 * and the notes he writes down after a drive (both in data/p2p-sources.json,
 * built by tools/p2p/build_sources.py), the site's Point to Point articles,
 * and the invite counts read daily from Roamer's tracker (PointToPointRollout).
 * The model only ever sees these, and every source
 * it cites is checked against them here before it reaches the page, so a
 * link always points at a real video moment or a real post.
 */
class PointToPoint {

	/** Verdicts the model may give. */
	public const VERDICTS = array( 'yes', 'sometimes', 'no', 'rivian_no', 'info', 'not_covered', 'off_topic' );

	/** Verdicts that carry no answer. */
	public const EMPTY_VERDICTS = array( 'not_covered', 'off_topic' );

	/** Longest article text sent to the model, in characters. */
	private const ARTICLE_MAX_CHARS = 12000;

	/** Most sources shown under an answer. */
	public const MAX_SOURCES = 4;

	/** Seconds a video link starts before the cited moment. */
	public const LEAD_IN = 5;

	/** @var array|null */
	private $videos = null;

	/** @var array|null */
	private $drives = null;

	/**
	 * Path of the notes file: an override in uploads, else the bundled copy.
	 */
	public function sources_path(): string {
		$path = '';
		if ( function_exists( 'wp_upload_dir' ) ) {
			$uploads = wp_upload_dir( null, false );
			if ( ! empty( $uploads['basedir'] ) ) {
				$path = trailingslashit( $uploads['basedir'] ) . 'riviantrackr-p2p/p2p-sources.json';
			}
		}
		if ( '' === $path || ! is_readable( $path ) ) {
			$path = dirname( __DIR__ ) . '/data/p2p-sources.json';
		}
		return (string) apply_filters( 'riviantrackr_p2p_sources_path', $path );
	}

	/**
	 * Videos with their notes, oldest first.
	 *
	 * @return array<int, array>
	 */
	public function videos(): array {
		if ( null === $this->videos ) {
			$this->load();
		}
		return $this->videos;
	}

	/**
	 * Drive notes, oldest first.
	 *
	 * @return array<int, array>
	 */
	public function drives(): array {
		if ( null === $this->drives ) {
			$this->load();
		}
		return $this->drives;
	}

	private function load(): void {
		$path         = $this->sources_path();
		$raw          = (string) ( is_readable( $path ) ? file_get_contents( $path ) : '' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$this->videos = self::parse_videos( $raw );
		$this->drives = self::parse_drives( $raw );
	}

	/**
	 * Parse the drive notes from the notes file. Notes are numbered from 1.
	 *
	 * @param string $json File contents.
	 * @return array<int, array>
	 */
	public static function parse_drives( string $json ): array {
		$data = json_decode( $json, true );
		if ( ! is_array( $data ) || empty( $data['drives'] ) || ! is_array( $data['drives'] ) ) {
			return array();
		}
		$out = array();
		foreach ( $data['drives'] as $d ) {
			if ( empty( $d['id'] ) || ! preg_match( '/^[a-z0-9-]{4,40}$/', (string) $d['id'] ) || empty( $d['date'] ) || empty( $d['notes'] ) || ! is_array( $d['notes'] ) ) {
				continue;
			}
			$notes = array();
			foreach ( $d['notes'] as $n ) {
				if ( empty( $n['note'] ) ) {
					continue;
				}
				$notes[] = array(
					'n'      => count( $notes ) + 1,
					'topic'  => (string) ( $n['topic'] ?? '' ),
					'note'   => (string) $n['note'],
					'quote'  => (string) ( $n['quote'] ?? '' ),
					'result' => (string) ( $n['result'] ?? 'info' ),
					'url'    => self::note_url( (string) ( $n['url'] ?? '' ) ),
				);
			}
			if ( ! $notes ) {
				continue;
			}
			$out[] = array(
				'id'       => (string) $d['id'],
				'date'     => (string) $d['date'],
				'vehicle'  => (string) ( $d['vehicle'] ?? '' ),
				'software' => (string) ( $d['software'] ?? '' ),
				'beta'     => (string) ( $d['beta'] ?? '' ),
				'notes'    => $notes,
			);
		}
		usort(
			$out,
			static function ( $a, $b ) {
				return strcmp( $a['date'], $b['date'] );
			}
		);
		return $out;
	}

	/**
	 * A drive note's link (a post or clip that shows it), or "" unless it is
	 * https on X, YouTube or this site.
	 *
	 * @param string $url From drives.json.
	 */
	public static function note_url( string $url ): string {
		$parts = wp_parse_url( $url );
		$host  = strtolower( (string) ( $parts['host'] ?? '' ) );
		$ok    = array( 'x.com', 'twitter.com', 'youtube.com', 'www.youtube.com', 'youtu.be', 'riviantrackr.com' );
		return ( 'https' === ( $parts['scheme'] ?? '' ) && in_array( $host, $ok, true ) ) ? $url : '';
	}

	/**
	 * The newest date across the sources, as Y-m-d: when the box last learned something.
	 *
	 * @param array $videos   From videos().
	 * @param array $articles From articles().
	 * @param array $drives   From drives().
	 */
	public static function last_updated( array $videos, array $articles, array $drives = array() ): string {
		$dates = array();
		foreach ( array_merge( $videos, $drives ) as $v ) {
			$dates[] = (string) $v['date'];
		}
		foreach ( $articles as $a ) {
			$dates[] = substr( (string) ( $a['modified_local'] ?? $a['date'] ), 0, 10 );
		}
		$dates = array_filter( $dates );
		return $dates ? (string) max( $dates ) : '';
	}

	/**
	 * Parse and clean the notes file.
	 *
	 * @param string $json File contents.
	 * @return array<int, array>
	 */
	public static function parse_videos( string $json ): array {
		$data = json_decode( $json, true );
		if ( ! is_array( $data ) || empty( $data['videos'] ) || ! is_array( $data['videos'] ) ) {
			return array();
		}
		$out = array();
		foreach ( $data['videos'] as $v ) {
			if ( empty( $v['id'] ) || ! preg_match( '/^[A-Za-z0-9_-]{6,20}$/', (string) $v['id'] ) || empty( $v['notes'] ) || ! is_array( $v['notes'] ) ) {
				continue;
			}
			$notes = array();
			foreach ( $v['notes'] as $n ) {
				if ( ! isset( $n['s'], $n['note'] ) ) {
					continue;
				}
				$notes[] = array(
					's'      => max( 0, (int) $n['s'] ),
					'topic'  => (string) ( $n['topic'] ?? '' ),
					'note'   => (string) $n['note'],
					'quote'  => (string) ( $n['quote'] ?? '' ),
					'result' => (string) ( $n['result'] ?? 'info' ),
				);
			}
			$out[] = array(
				'id'       => (string) $v['id'],
				'title'    => (string) ( $v['title'] ?? '' ),
				'date'     => (string) ( $v['date'] ?? '' ),
				'kind'     => (string) ( $v['kind'] ?? 'Video' ),
				'vehicle'  => (string) ( $v['vehicle'] ?? '' ),
				'software' => (string) ( $v['software'] ?? '' ),
				'beta'     => (string) ( $v['beta'] ?? '' ),
				'length'   => (int) ( $v['length'] ?? 0 ),
				'hash'     => (string) ( $v['transcript_hash'] ?? '' ),
				'notes'    => $notes,
			);
		}
		usort(
			$out,
			static function ( $a, $b ) {
				return strcmp( $a['date'], $b['date'] );
			}
		);
		return $out;
	}

	/**
	 * Published Point to Point articles, oldest first.
	 *
	 * Posts with "Point to Point" in the title, plus any IDs added through the
	 * riviantrackr_p2p_post_ids filter (articles that cover it without saying
	 * so in the title).
	 *
	 * @return array<int, array>
	 */
	public function articles(): array {
		global $wpdb;
		$ids = $wpdb->get_col( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
			$wpdb->prepare(
				"SELECT ID FROM {$wpdb->posts} WHERE post_status = 'publish' AND post_type IN ('post','news') AND post_title LIKE %s",
				'%' . $wpdb->esc_like( 'Point to Point' ) . '%'
			)
		);
		$ids = array_merge( array_map( 'intval', (array) $ids ), array_map( 'intval', (array) apply_filters( 'riviantrackr_p2p_post_ids', array() ) ) );
		$ids = array_values( array_unique( array_filter( $ids ) ) );
		if ( empty( $ids ) ) {
			return array();
		}

		$posts = get_posts(
			array(
				'post__in'         => $ids,
				'post_type'        => 'any',
				'post_status'      => 'publish',
				'posts_per_page'   => 40,
				'orderby'          => 'date',
				'order'            => 'ASC',
				'suppress_filters' => true,
			)
		);

		$out = array();
		foreach ( $posts as $post ) {
			$text = preg_replace( '#<style\b[^>]*>.*?</style>|<script\b[^>]*>.*?</script>#is', ' ', (string) $post->post_content );
			$text = wp_strip_all_tags( strip_shortcodes( (string) $text ) );
			$text = trim( (string) preg_replace( '/\s+/', ' ', html_entity_decode( $text, ENT_QUOTES, 'UTF-8' ) ) );
			$out[] = array(
				'id'             => (int) $post->ID,
				'title'          => html_entity_decode( get_the_title( $post ), ENT_QUOTES, 'UTF-8' ),
				'url'            => (string) get_permalink( $post ),
				'date'           => get_the_date( 'Y-m-d', $post ),
				'modified'       => (string) $post->post_modified_gmt,
				'modified_local' => (string) $post->post_modified,
				'content'        => mb_substr( $text, 0, self::ARTICLE_MAX_CHARS ),
			);
		}
		return $out;
	}

	/**
	 * The knowledge block sent to the model. Kept byte-stable between
	 * requests so the prompt cache holds.
	 *
	 * @param array $videos   From videos().
	 * @param array $articles From articles().
	 * @param array $drives   From drives().
	 */
	public static function format_knowledge( array $videos, array $articles, array $drives = array(), array $rollout = array() ): string {
		$text = "VIDEO NOTES\nEach video lists notes as [s=SECONDS H:MM:SS] topic (result): note \"quote\".\n\n";
		foreach ( $videos as $v ) {
			$text .= "VIDEO id={$v['id']} | {$v['kind']} | recorded {$v['date']} | {$v['vehicle']} | software {$v['software']}" . self::beta_note( $v ) . "\nTitle: {$v['title']}\n";
			foreach ( $v['notes'] as $n ) {
				$text .= '[s=' . $n['s'] . ' ' . self::clock( $n['s'] ) . '] ' . $n['topic'] . ' (' . $n['result'] . '): ' . $n['note'];
				if ( '' !== $n['quote'] ) {
					$text .= ' "' . $n['quote'] . '"';
				}
				$text .= "\n";
			}
			$text .= "\n";
		}
		if ( $drives ) {
			$text .= "DRIVE NOTES\nThings I wrote down after a drive, with no video. Entries marked \"answers written down\" cover all my drives up to that date, so never say they happened on a drive that day. Each drive lists notes as [n=NUMBER] topic (result): note \"my words\".\n\n";
			foreach ( $drives as $d ) {
				$when  = 0 === strpos( $d['id'], 'notes-' ) ? 'answers written down' : 'driven';
				$text .= "DRIVE id={$d['id']} | {$when} {$d['date']} | {$d['vehicle']} | software {$d['software']}" . self::beta_note( $d ) . "\n";
				foreach ( $d['notes'] as $n ) {
					$text .= '[n=' . $n['n'] . '] ' . $n['topic'] . ' (' . $n['result'] . '): ' . $n['note'];
					if ( '' !== $n['quote'] ) {
						$text .= ' "' . $n['quote'] . '"';
					}
					$text .= "\n";
				}
				$text .= "\n";
			}
		}
		$text .= self::format_rollout( $rollout );
		$text .= "ARTICLES\n\n";
		foreach ( $articles as $a ) {
			$text .= "ARTICLE id={$a['id']} | published {$a['date']}\nTitle: {$a['title']}\n{$a['content']}\n\n";
		}
		return $text;
	}

	/**
	 * Changes whenever a video or an article changes, for cache keys.
	 */
	public static function fingerprint( array $videos, array $articles, array $drives = array(), array $rollout = array() ): string {
		$parts = array( self::format_rollout( $rollout ) );
		foreach ( $videos as $v ) {
			$parts[] = $v['id'] . ':' . $v['hash'] . ':' . md5( (string) wp_json_encode( $v['notes'] ) ) . ':' . $v['beta'];
		}
		foreach ( $drives as $d ) {
			$parts[] = $d['id'] . ':' . md5( (string) wp_json_encode( $d['notes'] ) ) . ':' . $d['beta'];
		}
		foreach ( $articles as $a ) {
			$parts[] = $a['id'] . ':' . $a['modified'];
		}
		return substr( md5( implode( '|', $parts ) ), 0, 12 );
	}

	/**
	 * Check the model's answer against the sources and build what the page shows.
	 *
	 * Video sources must name a known video and a time inside it. Drive
	 * sources must name a known drive and one of its notes. Article sources
	 * must name a known article. URLs, titles and dates come from the
	 * sources, never from the model.
	 *
	 * @param array $raw      Decoded model output.
	 * @param array $videos   From videos().
	 * @param array $articles From articles().
	 * @param array $drives   From drives().
	 * @return array|null Answer for the page, or null when it is unusable.
	 */
	public static function normalize_answer( array $raw, array $videos, array $articles, array $drives = array(), array $rollout = array() ): ?array {
		$verdict = isset( $raw['verdict'] ) ? (string) $raw['verdict'] : '';
		$answer  = isset( $raw['answer'] ) ? trim( wp_strip_all_tags( (string) $raw['answer'] ) ) : '';
		if ( ! in_array( $verdict, self::VERDICTS, true ) ) {
			return null;
		}
		$empty = in_array( $verdict, self::EMPTY_VERDICTS, true );
		if ( '' === $answer && ! $empty ) {
			return null;
		}

		$vid = array();
		foreach ( $videos as $v ) {
			$vid[ $v['id'] ] = $v;
		}
		$art = array();
		foreach ( $articles as $a ) {
			$art[ $a['id'] ] = $a;
		}
		$drv = array();
		foreach ( $drives as $d ) {
			$drv[ $d['id'] ] = $d;
		}

		$sources  = array();
		$seen     = array();
		$software = array();
		foreach ( ( isset( $raw['sources'] ) && is_array( $raw['sources'] ) ? $raw['sources'] : array() ) as $s ) {
			if ( count( $sources ) >= self::MAX_SOURCES ) {
				break;
			}
			$label = isset( $s['label'] ) ? trim( wp_strip_all_tags( (string) $s['label'] ) ) : '';
			$type  = isset( $s['type'] ) ? (string) $s['type'] : '';
			if ( 'video' === $type ) {
				$id = isset( $s['video_id'] ) ? (string) $s['video_id'] : '';
				$at = isset( $s['seconds'] ) ? (int) $s['seconds'] : -1;
				if ( ! isset( $vid[ $id ] ) || $at < 0 || ( $vid[ $id ]['length'] > 0 && $at > $vid[ $id ]['length'] ) ) {
					continue;
				}
				$key = $id . '@' . $at;
				if ( isset( $seen[ $key ] ) ) {
					continue;
				}
				$seen[ $key ] = true;
				$v            = $vid[ $id ];
				if ( '' !== $v['software'] ) {
					$software[ $v['software'] ] = $v['beta'];
				}
				$sources[] = array(
					'type'  => 'video',
					'time'  => self::clock( $at, false ),
					'url'   => 'https://youtu.be/' . rawurlencode( $id ) . '?t=' . max( 0, $at - self::LEAD_IN ),
					'label' => '' !== $label ? $label : $v['title'],
					'from'  => $v['title'],
					'date'  => self::full_date( $v['date'] ),
				);
			} elseif ( 'rollout' === $type ) {
				if ( empty( $rollout['invited'] ) || empty( $rollout['fetched'] ) || isset( $seen['rollout'] ) ) {
					continue;
				}
				$seen['rollout'] = true;
				$sources[]       = array(
					'type'  => 'rollout',
					'time'  => '',
					'url'   => PointToPointRollout::URL,
					'label' => "Roamer's invite tracker",
					'from'  => 'Read daily',
					'date'  => self::full_date( substr( (string) $rollout['fetched'], 0, 10 ) ),
				);
			} elseif ( 'drive' === $type ) {
				$id = isset( $s['video_id'] ) ? (string) $s['video_id'] : '';
				$n  = isset( $s['seconds'] ) ? (int) $s['seconds'] : 0;
				if ( ! isset( $drv[ $id ] ) || $n < 1 || $n > count( $drv[ $id ]['notes'] ) || isset( $seen[ $id . '#' . $n ] ) ) {
					continue;
				}
				$seen[ $id . '#' . $n ] = true;
				$d                      = $drv[ $id ];
				if ( '' !== $d['software'] ) {
					$software[ $d['software'] ] = $d['beta'];
				}
				$sources[] = array(
					'type'  => 'drive',
					'time'  => '',
					'url'   => $d['notes'][ $n - 1 ]['url'],
					'label' => '' !== $label ? $label : $d['notes'][ $n - 1 ]['note'],
					'from'  => 'My drive notes',
					'date'  => self::full_date( $d['date'] ),
				);
			} elseif ( 'article' === $type ) {
				$id = isset( $s['post_id'] ) ? (int) $s['post_id'] : 0;
				if ( ! isset( $art[ $id ] ) || isset( $seen[ 'a' . $id ] ) ) {
					continue;
				}
				$seen[ 'a' . $id ] = true;
				$sources[]         = array(
					'type'  => 'article',
					'time'  => '',
					'url'   => $art[ $id ]['url'],
					'label' => $art[ $id ]['title'],
					'from'  => 'Article',
					'date'  => self::full_date( $art[ $id ]['date'] ),
				);
			}
		}

		// An answer with nothing to back it is not shown.
		if ( empty( $sources ) && ! $empty ) {
			$verdict = 'not_covered';
			$empty   = true;
		}

		$versions = array_keys( $software );
		sort( $versions );

		return array(
			'verdict'  => $verdict,
			'answer'   => $empty ? '' : $answer,
			'sources'  => $empty ? array() : $sources,
			'software' => $empty ? '' : (string) end( $versions ),
			'beta'     => $empty || ! $versions ? '' : (string) $software[ end( $versions ) ],
		);
	}

	/**
	 * The invite counts for the knowledge block, or "" when none were read.
	 * The history lists the days the count changed, at most the last 12.
	 *
	 * @param array $rollout From PointToPointRollout::data().
	 */
	public static function format_rollout( array $rollout ): string {
		if ( empty( $rollout['invited'] ) || empty( $rollout['fetched'] ) ) {
			return '';
		}
		$day  = substr( (string) $rollout['fetched'], 0, 10 );
		$text = "INVITES\nRoamer's invite tracker, read daily. Cite it as type rollout. On {$day}: " . (int) $rollout['invited'] . ' of the ' . (int) ( $rollout['eligible'] ?? 0 ) . ' R2s and Gen 2 R1s on Roamer were selected for early access';
		if ( ! empty( $rollout['enrolled'] ) ) {
			$text .= ', and ' . (int) $rollout['enrolled'] . ' of them had accepted and enrolled';
		}
		$text .= ". Roamer only counts owners who share publicly, so Rivian's own total is likely higher.\n";
		$text .= "When will a state, area or owner get an invite: my answer is that we don't know yet how Rivian plans to roll out invites for Point to Point, so keep an eye on Roamer's invite tracker. Give that answer as info and cite the tracker.\n";
		$history = isset( $rollout['history'] ) && is_array( $rollout['history'] ) ? $rollout['history'] : array();
		$changes = array();
		$last    = null;
		foreach ( $history as $d => $counts ) {
			if ( $counts[0] !== $last ) {
				$changes[ $d ] = $counts;
				$last          = $counts[0];
			}
		}
		if ( count( $changes ) > 1 ) {
			$rows = array();
			foreach ( array_slice( $changes, -12, null, true ) as $d => $counts ) {
				$rows[] = $d . ' ' . (int) $counts[0] . ' selected' . ( $counts[1] ? ', ' . (int) $counts[1] . ' enrolled' : '' );
			}
			$text .= 'How it grew: ' . implode( '; ', $rows ) . ".\n";
		}
		return $text . "\n";
	}

	/**
	 * " (first external beta)" for a video or drive that names its beta, else "".
	 *
	 * @param array $source A video or drive.
	 */
	private static function beta_note( array $source ): string {
		return '' !== ( $source['beta'] ?? '' ) ? ' (' . strtolower( $source['beta'] ) . ')' : '';
	}

	/**
	 * Seconds as H:MM:SS (or M:SS when $pad_hours is false and under an hour).
	 */
	public static function clock( int $s, bool $pad_hours = true ): string {
		$h = intdiv( $s, 3600 );
		$m = intdiv( $s % 3600, 60 );
		$r = $s % 60;
		if ( ! $pad_hours && 0 === $h ) {
			return sprintf( '%d:%02d', $m, $r );
		}
		return sprintf( '%d:%02d:%02d', $h, $m, $r );
	}

	/**
	 * 2026-12-19 as "December 19, 2026".
	 */
	public static function full_date( string $ymd ): string {
		$t = strtotime( $ymd . ' 12:00:00 UTC' );
		return $t ? gmdate( 'F j, Y', $t ) : '';
	}
}
