<?php
declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use RivianTrackr\AISearchSummary\PointToPointRollout;

class PointToPointRolloutTest extends TestCase {

	public function test_reads_the_invite_line(): void {
		$html = '<main><h2>4.4% invited to Point to Point Early Access</h2><p><span class="n">384</span> of the 8,765 R2s and Gen 2 R1s on Roamer</p><script>var x="1 of the 2 R2s and Gen 2 R1s on Roamer";</script></main>';
		$this->assertSame( array( 'invited' => 384, 'eligible' => 8765 ), PointToPointRollout::parse( $html ) );
	}

	public function test_handles_large_numbers(): void {
		$this->assertSame(
			array( 'invited' => 12034, 'eligible' => 20500 ),
			PointToPointRollout::parse( '<p>12,034 of the 20,500 R2s and Gen 2 R1s on Roamer</p>' )
		);
	}

	public function test_rejects_a_changed_page(): void {
		$this->assertNull( PointToPointRollout::parse( '<p>384 owners invited</p>' ) );
		$this->assertNull( PointToPointRollout::parse( '' ) );
	}

	public function test_rejects_impossible_numbers(): void {
		$this->assertNull( PointToPointRollout::parse( '<p>0 of the 8,765 R2s and Gen 2 R1s on Roamer</p>' ) );
		$this->assertNull( PointToPointRollout::parse( '<p>9,000 of the 8,765 R2s and Gen 2 R1s on Roamer</p>' ) );
	}
	public function test_parse_reads_enrolled_when_shown(): void {
		$html = '<p>389 of the 8,902 R2s and Gen 2 R1s on Roamer</p><p>Rivian sent them an invitation. 374 have accepted and are enrolled.</p>';
		$this->assertSame( array( 'invited' => 389, 'eligible' => 8902, 'enrolled' => 374 ), PointToPointRollout::parse( $html ) );
	}

	public function test_history_keeps_one_row_a_day_and_the_last_180(): void {
		$h = PointToPointRollout::add_history( array(), '2026-12-26', array( 'invited' => 389, 'enrolled' => 374 ) );
		$h = PointToPointRollout::add_history( $h, '2026-12-26', array( 'invited' => 390, 'enrolled' => 375 ) );
		$this->assertSame( array( '2026-12-26' => array( 390, 375 ) ), $h );
		for ( $i = 1; $i <= 200; $i++ ) {
			$h = PointToPointRollout::add_history( $h, gmdate( 'Y-m-d', strtotime( '2026-12-26 +' . $i . ' days' ) ), array( 'invited' => 390 + $i ) );
		}
		$this->assertCount( 180, $h );
		$this->assertSame( 590, end( $h )[0] );
	}
}
