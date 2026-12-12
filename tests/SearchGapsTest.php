<?php
declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use RivianTrackr\AISearchSummary\SearchGaps;

class SearchGapsTest extends TestCase {

	public function test_normalize_lowercases_decodes_and_collapses(): void {
		$this->assertSame( "r2 o'reilly", SearchGaps::normalize( "  R2   O&#039;Reilly " ) );
	}

	public function test_noise_filter(): void {
		$this->assertFalse( SearchGaps::is_noise( 'r2 lease' ) );
		$this->assertFalse( SearchGaps::is_noise( 'r1s gen 1 any self driving updates?' ) );
		$this->assertFalse( SearchGaps::is_noise( 'semi-active suspension' ) );
		$this->assertTrue( SearchGaps::is_noise( SearchGaps::normalize( "zzz%&#039; or (post_type=&#039;emd_ticket&#039;) or &#039;x" ) ) );
		$this->assertTrue( SearchGaps::is_noise( '' ) );
		$this->assertTrue( SearchGaps::is_noise( str_repeat( 'a', 81 ) ) );
	}

	public function test_phrase_match_and_gap_rules(): void {
		$site = array(
			array( 'query' => 'lease', 'searches' => 5, 'results' => 30 ),
			array( 'query' => 'rivian care', 'searches' => 9, 'results' => 30 ),
			array( 'query' => 'gear guard', 'searches' => 4, 'results' => 30 ),
			array( 'query' => 'vin', 'searches' => 6, 'results' => 30 ),
			array( 'query' => 'ai', 'searches' => 3, 'results' => 30 ),
		);
		$gsc = array(
			array( 'query' => 'r2 lease', 'clicks' => 0, 'impressions' => 10, 'position' => 20.0 ),
			array( 'query' => 'rivian lease deals', 'clicks' => 0, 'impressions' => 30, 'position' => 12.0 ),
			array( 'query' => 'release notes', 'clicks' => 50, 'impressions' => 900, 'position' => 2.0 ),
			array( 'query' => 'rivian care', 'clicks' => 44, 'impressions' => 1067, 'position' => 3.6 ),
			array( 'query' => 'gear guard', 'clicks' => 0, 'impressions' => 54, 'position' => 9.2 ),
			array( 'query' => 'rivian vineyard', 'clicks' => 3, 'impressions' => 40, 'position' => 4.0 ),
			array( 'query' => 'Rivian AI assistant', 'clicks' => 0, 'impressions' => 5, 'position' => 6.0 ),
		);

		$rows = SearchGaps::build_rows( $site, $gsc );
		$by   = array_column( $rows, null, 'query' );

		// "release notes" must not count toward "lease", and "vineyard" not toward "vin".
		$this->assertSame( 40, $by['lease']['impressions'] );
		$this->assertSame( 2, $by['lease']['google_queries'] );
		$this->assertSame( 14.0, $by['lease']['position'] );
		$this->assertSame( 'past_page_one', $by['lease']['gap'] );

		$this->assertSame( 'not_in_google', $by['vin']['gap'] );
		$this->assertNull( $by['vin']['position'] );

		$this->assertSame( 'no_clicks', $by['gear guard']['gap'] );
		$this->assertSame( 'no_clicks', $by['ai']['gap'] );

		// A query with clicks on page one is not a gap.
		$this->assertArrayNotHasKey( 'rivian care', $by );

		// Sorted by site searches, most first.
		$this->assertSame( array( 'vin', 'lease', 'gear guard', 'ai' ), array_column( $rows, 'query' ) );
	}

	public function test_limit(): void {
		$site = array();
		for ( $i = 0; $i < 5; $i++ ) {
			$site[] = array( 'query' => 'q' . $i, 'searches' => 2, 'results' => 0 );
		}
		$this->assertCount( 3, SearchGaps::build_rows( $site, array(), 3 ) );
	}
}
