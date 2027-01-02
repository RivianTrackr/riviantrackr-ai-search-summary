<?php
declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use RivianTrackr\AISearchSummary\ApiHandler;
use RivianTrackr\AISearchSummary\PointToPoint;
use RivianTrackr\AISearchSummary\PointToPointBox;

class PointToPointTest extends TestCase {

	private function videos(): array {
		return PointToPoint::parse_videos(
			json_encode(
				array(
					'videos' => array(
						array(
							'id'              => 'rr9imx_EL5k',
							'title'           => 'Rivian R1S Point to Point Beta vs I-4, Disney and Florida Traffic',
							'date'            => '2026-12-19',
							'kind'            => 'Livestream',
							'vehicle'         => 'R1S Gen 2',
							'software'        => '2026.46',
							'length'          => 9143,
							'transcript_hash' => 'abc',
							'notes'           => array(
								array( 's' => 2113, 'topic' => 'speed humps', 'note' => 'It was a 50 50 chance.', 'quote' => '50 50', 'result' => 'mixed' ),
							),
						),
						array( 'id' => 'bad id!', 'notes' => array( array( 's' => 1, 'note' => 'x' ) ) ),
						array(
							'id'       => '0h2A6eo-Wcc',
							'title'    => 'Dec 16 stream',
							'date'     => '2026-12-16',
							'software' => '2026.46',
							'length'   => 9182,
							'notes'    => array( array( 's' => 1728, 'note' => 'It slowed almost to a stop.' ) ),
						),
					),
				)
			)
		);
	}

	private function articles(): array {
		return array(
			array(
				'id'       => 20244,
				'title'    => 'How to Use Rivian Point to Point',
				'url'      => 'https://riviantrackr.com/news/rivian-point-to-point-guide/',
				'date'     => '2026-12-10',
				'modified' => '2026-12-10 12:00:00',
				'content'  => 'It will not park.',
			),
		);
	}

	public function test_parse_drops_bad_ids_and_sorts_by_date(): void {
		$v = $this->videos();
		$this->assertCount( 2, $v );
		$this->assertSame( '0h2A6eo-Wcc', $v[0]['id'] );
		$this->assertSame( 'info', $v[0]['notes'][0]['result'] );
		$this->assertSame( array(), PointToPoint::parse_videos( 'not json' ) );
	}

	public function test_knowledge_block_lists_seconds_and_article_ids(): void {
		$k = PointToPoint::format_knowledge( $this->videos(), $this->articles() );
		$this->assertStringContainsString( 'VIDEO id=rr9imx_EL5k', $k );
		$this->assertStringContainsString( '[s=2113 0:35:13] speed humps (mixed): It was a 50 50 chance. "50 50"', $k );
		$this->assertStringContainsString( 'ARTICLE id=20244', $k );
		$this->assertSame( $k, PointToPoint::format_knowledge( $this->videos(), $this->articles() ) );
	}

	public function test_written_answers_are_not_labeled_as_a_drive(): void {
		$d = PointToPoint::parse_drives( (string) file_get_contents( dirname( __DIR__ ) . '/data/p2p-sources.json' ) );
		$k = PointToPoint::format_knowledge( $this->videos(), $this->articles(), $d );
		$this->assertStringContainsString( 'DRIVE id=notes-2027-01-01 | answers written down 2027-01-01', $k );
		$this->assertStringContainsString( 'DRIVE id=drive-2026-12-26 | driven 2026-12-26', $k );
	}

	public function test_fingerprint_changes_when_a_video_note_is_reworded(): void {
		$v = $this->videos();
		$a = PointToPoint::fingerprint( $v, $this->articles() );

		$v[0]['notes'][0]['note'] .= ' Reworded.';
		$this->assertNotSame( $a, PointToPoint::fingerprint( $v, $this->articles() ) );
	}

	public function test_fingerprint_changes_with_articles(): void {
		$a = PointToPoint::fingerprint( $this->videos(), $this->articles() );
		$art = $this->articles();
		$art[0]['modified'] = '2026-12-24 08:00:00';
		$this->assertNotSame( $a, PointToPoint::fingerprint( $this->videos(), $art ) );
	}

	public function test_normalize_builds_links_from_sources(): void {
		$out = PointToPoint::normalize_answer(
			array(
				'verdict' => 'sometimes',
				'answer'  => 'It slowed for most of them.',
				'sources' => array(
					array( 'type' => 'video', 'video_id' => 'rr9imx_EL5k', 'seconds' => 2113, 'post_id' => 0, 'label' => '"50 50"' ),
					array( 'type' => 'video', 'video_id' => 'rr9imx_EL5k', 'seconds' => 2113, 'post_id' => 0, 'label' => 'dup' ),
					array( 'type' => 'video', 'video_id' => 'made_up_id', 'seconds' => 10, 'post_id' => 0, 'label' => 'x' ),
					array( 'type' => 'video', 'video_id' => 'rr9imx_EL5k', 'seconds' => 99999, 'post_id' => 0, 'label' => 'too late' ),
					array( 'type' => 'article', 'video_id' => '', 'seconds' => 0, 'post_id' => 20244, 'label' => 'ignored' ),
					array( 'type' => 'article', 'video_id' => '', 'seconds' => 0, 'post_id' => 1, 'label' => 'x' ),
				),
			),
			$this->videos(),
			$this->articles()
		);
		$this->assertSame( 'sometimes', $out['verdict'] );
		$this->assertCount( 2, $out['sources'] );
		$this->assertSame( 'https://youtu.be/rr9imx_EL5k?t=2108', $out['sources'][0]['url'] );
		$this->assertSame( '35:13', $out['sources'][0]['time'] );
		$this->assertSame( 'December 19, 2026', $out['sources'][0]['date'] );
		$this->assertSame( 'How to Use Rivian Point to Point', $out['sources'][1]['label'] );
		$this->assertSame( '2026.46', $out['software'] );
	}

	public function test_unbacked_verdict_becomes_not_covered(): void {
		$out = PointToPoint::normalize_answer(
			array( 'verdict' => 'yes', 'answer' => 'Sure.', 'sources' => array() ),
			$this->videos(),
			$this->articles()
		);
		$this->assertSame( 'not_covered', $out['verdict'] );
		$this->assertSame( '', $out['answer'] );
		$this->assertNull( PointToPoint::normalize_answer( array( 'verdict' => 'maybe' ), array(), array() ) );
	}

	public function test_rivian_no_is_a_verdict(): void {
		$out = PointToPoint::normalize_answer(
			array(
				'verdict' => 'rivian_no',
				'answer'  => 'Rivian says not to use it on wet roads.',
				'sources' => array( array( 'type' => 'article', 'video_id' => '', 'seconds' => 0, 'post_id' => 20244, 'label' => '' ) ),
			),
			$this->videos(),
			$this->articles()
		);
		$this->assertSame( 'rivian_no', $out['verdict'] );
		$this->assertContains( 'rivian_no', ( new ApiHandler() )->get_p2p_response_schema()['properties']['verdict']['enum'] );
	}

	public function test_clock(): void {
		$this->assertSame( '1:04:57', PointToPoint::clock( 3897 ) );
		$this->assertSame( '4:57', PointToPoint::clock( 297, false ) );
	}

	public function test_question_normalize(): void {
		$this->assertSame( 'can it park', PointToPointBox::normalize( "  Can it   PARK?? " ) );
	}

	public function test_p2p_schema_is_strict(): void {
		$s = ( new ApiHandler() )->get_p2p_response_schema();
		$this->assertFalse( $s['additionalProperties'] );
		$this->assertSame( array( 'verdict', 'answer', 'sources' ), $s['required'] );
		$this->assertFalse( $s['properties']['sources']['items']['additionalProperties'] );
	}

	public function test_bundled_notes_file_parses(): void {
		$v = PointToPoint::parse_videos( (string) file_get_contents( dirname( __DIR__ ) . '/data/p2p-sources.json' ) );
		$this->assertCount( 4, $v );
		foreach ( $v as $video ) {
			$this->assertNotEmpty( $video['notes'] );
			foreach ( $video['notes'] as $n ) {
				$this->assertLessThanOrEqual( $video['length'], $n['s'] );
			}
		}
	}

	public function test_off_topic_is_kept_with_no_answer(): void {
		$out = PointToPoint::normalize_answer(
			array( 'verdict' => 'off_topic', 'answer' => '', 'sources' => array() ),
			$this->videos(),
			$this->articles()
		);
		$this->assertSame( 'off_topic', $out['verdict'] );
		$this->assertSame( '', $out['answer'] );
		$this->assertSame( array(), $out['sources'] );
		$this->assertContains( 'off_topic', ( new ApiHandler() )->get_p2p_response_schema()['properties']['verdict']['enum'] );
	}

	public function test_not_covered_list_skips_off_topic_and_old(): void {
		update_option(
			PointToPointBox::QUESTIONS_OPTION,
			array(
				'a' => array( 'q' => 'Railroad crossings?', 'verdict' => 'not_covered', 'first' => 200 ),
				'b' => array( 'q' => 'Can it drift?', 'verdict' => 'off_topic', 'first' => 300 ),
				'c' => array( 'q' => 'Wide turns?', 'verdict' => 'not_covered', 'first' => 100 ),
				'd' => array( 'q' => 'Roundabouts?', 'verdict' => 'yes', 'first' => 400 ),
			)
		);
		$this->assertSame( array( 'Wide turns?', 'Railroad crossings?' ), PointToPointBox::not_covered() );
		$this->assertSame( array( 'Railroad crossings?' ), PointToPointBox::not_covered( 150 ) );
		delete_option( PointToPointBox::QUESTIONS_OPTION );
	}

	public function test_article_box_sends_the_question_to_the_hub(): void {
		$html = PointToPointBox::article_box_html( 'https://riviantrackr.com/point-to-point/' );
		$this->assertStringContainsString( 'action="https://riviantrackr.com/point-to-point/"', $html );
		$this->assertStringContainsString( 'name="ask"', $html );
		$this->assertStringContainsString( 'Ask anything about Point to Point', $html );
	}
	private function drives(): array {
		return PointToPoint::parse_drives(
			(string) json_encode(
				array(
					'drives' => array(
						array(
							'id'       => 'drive-2026-12-26',
							'date'     => '2026-12-26',
							'vehicle'  => 'R1S Gen 2',
							'software' => '2026.46',
							'beta'     => 'First external beta',
							'notes'    => array(
								array( 'topic' => 'solid lines', 'note' => 'It crossed solid lane lines.', 'quote' => 'Crossing solid lines', 'result' => 'struggled' ),
								array( 'topic' => 'left lane', 'note' => 'It kept wanting the left lane.', 'result' => 'struggled' ),
								array( 'topic' => 'dirt roads', 'note' => 'It worked on dirt roads.', 'result' => 'handled', 'url' => 'https://x.com/riviantrackr/status/1' ),
								array( 'topic' => 'bad link', 'note' => 'x', 'url' => 'javascript:alert(1)' ),
							),
						),
						array( 'id' => 'Bad ID', 'date' => '2026-12-27', 'notes' => array( array( 'note' => 'x' ) ) ),
					),
				)
			)
		);
	}

	public function test_drive_notes_are_numbered_and_bad_ids_dropped(): void {
		$d = $this->drives();
		$this->assertCount( 1, $d );
		$this->assertSame( array( 1, 2, 3, 4 ), array_column( $d[0]['notes'], 'n' ) );
		$this->assertSame( 'https://x.com/riviantrackr/status/1', $d[0]['notes'][2]['url'] );
		$this->assertSame( '', $d[0]['notes'][3]['url'] );
		$k = PointToPoint::format_knowledge( $this->videos(), $this->articles(), $d );
		$this->assertStringContainsString( 'DRIVE id=drive-2026-12-26 | driven 2026-12-26 | R1S Gen 2 | software 2026.46 (first external beta)', $k );
		$this->assertStringContainsString( '[n=1] solid lines (struggled): It crossed solid lane lines. "Crossing solid lines"', $k );
		$this->assertNotSame( PointToPoint::fingerprint( $this->videos(), $this->articles() ), PointToPoint::fingerprint( $this->videos(), $this->articles(), $d ) );
	}

	public function test_drive_sources_need_a_real_note_and_have_no_link(): void {
		$out = PointToPoint::normalize_answer(
			array(
				'verdict' => 'no',
				'answer'  => 'It changed lanes even after I canceled the blinker.',
				'sources' => array(
					array( 'type' => 'drive', 'video_id' => 'drive-2026-12-26', 'seconds' => 2, 'post_id' => 0, 'label' => '' ),
					array( 'type' => 'drive', 'video_id' => 'drive-2026-12-26', 'seconds' => 9, 'post_id' => 0, 'label' => 'x' ),
					array( 'type' => 'drive', 'video_id' => 'drive-2026-12-26', 'seconds' => 3, 'post_id' => 0, 'label' => 'Dirt road' ),
					array( 'type' => 'drive', 'video_id' => 'made-up', 'seconds' => 1, 'post_id' => 0, 'label' => 'x' ),
				),
			),
			$this->videos(),
			$this->articles(),
			$this->drives()
		);
		$this->assertCount( 2, $out['sources'] );
		$this->assertSame( 'https://x.com/riviantrackr/status/1', $out['sources'][1]['url'] );
		$this->assertSame( 'drive', $out['sources'][0]['type'] );
		$this->assertSame( '', $out['sources'][0]['url'] );
		$this->assertSame( 'It kept wanting the left lane.', $out['sources'][0]['label'] );
		$this->assertSame( 'December 26, 2026', $out['sources'][0]['date'] );
		$this->assertSame( 'First external beta', $out['beta'] );
		$this->assertContains( 'drive', ( new ApiHandler() )->get_p2p_response_schema()['properties']['sources']['items']['properties']['type']['enum'] );
	}

	public function test_last_updated_is_the_newest_source(): void {
		$this->assertSame( '2026-12-19', PointToPoint::last_updated( $this->videos(), $this->articles() ) );
		$this->assertSame( '2026-12-26', PointToPoint::last_updated( $this->videos(), $this->articles(), $this->drives() ) );
		$art                      = $this->articles();
		$art[0]['modified_local'] = '2026-12-28 09:00:00';
		$this->assertSame( '2026-12-28', PointToPoint::last_updated( $this->videos(), $art, $this->drives() ) );
		$this->assertSame( '', PointToPoint::last_updated( array(), array() ) );
	}

	public function test_bundled_sources_have_drive_notes(): void {
		$this->assertNotEmpty( PointToPoint::parse_drives( (string) file_get_contents( dirname( __DIR__ ) . '/data/p2p-sources.json' ) ) );
	}
	public function test_rollout_counts_are_knowledge_and_a_linked_source(): void {
		$r = array(
			'invited'  => 389,
			'eligible' => 8902,
			'enrolled' => 374,
			'fetched'  => '2026-12-26 15:40:02',
			'history'  => array( '2026-12-20' => array( 350, 0 ), '2026-12-21' => array( 350, 0 ), '2026-12-26' => array( 389, 374 ) ),
		);
		$k = PointToPoint::format_knowledge( $this->videos(), $this->articles(), array(), $r );
		$this->assertStringContainsString( 'On 2026-12-26: 389 of the 8902 R2s and Gen 2 R1s on Roamer were selected for early access, and 374 of them had accepted and enrolled', $k );
		$this->assertStringContainsString( 'How it grew: 2026-12-20 350 selected; 2026-12-26 389 selected, 374 enrolled.', $k );
		$this->assertStringContainsString( "we don't know yet how Rivian plans to roll out invites", $k );
		$this->assertSame( '', PointToPoint::format_rollout( array() ) );
		$this->assertNotSame( PointToPoint::fingerprint( $this->videos(), $this->articles() ), PointToPoint::fingerprint( $this->videos(), $this->articles(), array(), $r ) );

		$out = PointToPoint::normalize_answer(
			array(
				'verdict' => 'info',
				'answer'  => '389 owners on Roamer were selected as of Dec 26.',
				'sources' => array(
					array( 'type' => 'rollout', 'video_id' => '', 'seconds' => 0, 'post_id' => 0, 'label' => 'x' ),
					array( 'type' => 'rollout', 'video_id' => '', 'seconds' => 0, 'post_id' => 0, 'label' => 'dup' ),
				),
			),
			$this->videos(),
			$this->articles(),
			array(),
			$r
		);
		$this->assertCount( 1, $out['sources'] );
		$this->assertSame( 'https://evroamer.com/p2p', $out['sources'][0]['url'] );
		$this->assertSame( 'December 26, 2026', $out['sources'][0]['date'] );
		$this->assertSame( 'not_covered', PointToPoint::normalize_answer( array( 'verdict' => 'info', 'answer' => 'x', 'sources' => array( array( 'type' => 'rollout' ) ) ), array(), array() )['verdict'] );
	}
}
