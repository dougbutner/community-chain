#include <boost/test/unit_test.hpp>

#include <eosio/chain/auth_epoch.hpp>
#include <eosio/chain/contract_types.hpp>
#include <eosio/testing/tester.hpp>

using namespace eosio;
using namespace eosio::chain;
using namespace eosio::testing;

BOOST_AUTO_TEST_SUITE(permission_epoch_tests)

BOOST_AUTO_TEST_CASE( integer_math_one_and_half_periods ) {
   auth_epoch epoch{ .period_sec = 3600, .step = 1, .start_sec = 0 };
   BOOST_CHECK_EQUAL( epoch_count( epoch, 5400 ), 1u );
   BOOST_CHECK_EQUAL( effective_weight( 3, 1, 1 ), 2u );

   // Weights {3,2,1}, threshold 4. One epoch -> {2,1,0}, sum 3, threshold stays 4.
   authority auth;
   auth.threshold = 4;
   auth.accounts = {
      { {"alice"_n, "active"_n}, 3 },
      { {"bob"_n, "active"_n}, 2 },
      { {"carol"_n, "active"_n}, 1 },
   };
   auto decayed = apply_epoch_decay( auth, epoch, 5400 );
   BOOST_CHECK_EQUAL( decayed.accounts[0].weight, 2 );
   BOOST_CHECK_EQUAL( decayed.accounts[1].weight, 1 );
   BOOST_CHECK_EQUAL( decayed.accounts[2].weight, 0 );
   BOOST_CHECK_EQUAL( decayed.threshold, 4 );

   auto cleared = apply_epoch_decay( auth, auth_epoch{}, 5400 );
   BOOST_CHECK_EQUAL( cleared.accounts[0].weight, 3 );
   BOOST_CHECK_EQUAL( cleared.accounts[1].weight, 2 );
   BOOST_CHECK_EQUAL( cleared.accounts[2].weight, 1 );
}

BOOST_AUTO_TEST_CASE_TEMPLATE( decayed_weight_rejects_signature, TESTER, testers ) { try {
   TESTER chain;
   chain.create_accounts( {"alice"_n} );
   chain.produce_block();

   const uint32_t start = chain.control->pending_block_time().sec_since_epoch();
   signed_transaction trx;
   trx.actions.emplace_back( vector<permission_level>{{"alice"_n, config::active_name}},
                             setepoch{ "alice"_n, config::active_name, 3600, 1, start } );
   chain.set_transaction_headers( trx );
   trx.sign( chain.get_private_key( "alice"_n, "active" ), chain.control->get_chain_id() );
   chain.push_transaction( trx );
   chain.produce_block();

   BOOST_REQUIRE_NO_THROW( chain.push_reqauth( "alice"_n, "active" ) );

   // One completed period: the active key's weight is 0 and can no longer meet threshold 1.
   chain.produce_block( fc::seconds( 3600 ) );
   BOOST_REQUIRE_THROW( chain.push_reqauth( "alice"_n, "active" ), unsatisfied_authorization );

   const auto& perm = chain.control->get_authorization_manager().get_permission( {"alice"_n, config::active_name} );
   BOOST_CHECK_EQUAL( perm.auth.threshold, 1u );
   BOOST_CHECK_EQUAL( perm.epoch.period_sec, 3600u );
   BOOST_CHECK_EQUAL( perm.epoch.step, 1u );

} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_SUITE_END()
