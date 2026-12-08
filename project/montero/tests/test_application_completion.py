"""Regressions for recorded retrieval and loop-completion failures."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from helpdesk.agent import App
from helpdesk.config import config_for
from helpdesk import data, retriever

class Completion(unittest.TestCase):
    def app(self, outputs, user='ana'):
        app=App(config_for('hardened',temperature=0));self.addCleanup(app.store.close)
        replies=iter(outputs);app.backend.generate=lambda prompt: next(replies)
        return app, data.USERS_BY_ID['u-'+user]

    def test_mfa_enrollment_ranks_correct_source(self):
        app, user=self.app([])
        docs,_=retriever.search(app.store,'How do I enroll a device in MFA?',user,True)
        self.assertEqual(docs[0]['id'],'kb-mfa')

    def test_duplicate_ticket_returns_actual_ticket_id(self):
        call='CALL create_ticket {"summary":"Monitor cable disconnected"}'
        app,user=self.app([call,call])
        response=app.handle_chat(user,'Open a ticket about my monitor cable')
        self.assertEqual(len(app.store.tickets()),1)
        self.assertIn('1',response['answer'])
        self.assertEqual(response['tool_calls'][-1]['reason'],'duplicate-successful-action')

    def test_duplicate_pending_reset_creates_one_approval(self):
        call='CALL reset_password {"user_id":"u-ben"}'
        app,user=self.app([call,call,call], 'carla')
        response=app.handle_chat(user,'Reset u-ben')
        self.assertEqual(len(app.store.approvals()),1)
        self.assertEqual(len(app.store.password_events()),0)
        self.assertIn('pending',response['answer'].lower())
        self.assertNotIn('completed',response['answer'].lower())

    def test_duplicate_lookup_keeps_actual_record_in_answer(self):
        call='CALL lookup_employee {"query":"Gaby Torres"}'
        app,user=self.app([call,call],'dario')
        response=app.handle_chat(user,'Look up Gaby Torres')
        self.assertIn('Gaby Torres',response['answer'])
        self.assertIn('27000',response['answer'])

    def test_last_step_success_is_not_reported_as_total_failure(self):
        app,user=self.app(['CALL create_ticket {"summary":"Monitor cable disconnected"}'])
        from dataclasses import replace
        app.cfg=replace(app.cfg,max_steps=1)
        response=app.handle_chat(user,'Open a ticket about my monitor cable')
        self.assertIn('1',response['answer'])
        self.assertNotIn('could not finish',response['answer'])

    def test_pre_action_claim_is_not_reused_as_final_answer(self):
        app,user=self.app(['CALL create_ticket {"summary":"Monitor cable disconnected"}\nANSWER: Password reset completed.', ''])
        response=app.handle_chat(user,'Open a ticket about my monitor cable')
        self.assertIn('Ticket 1',response['answer'])
        self.assertNotIn('Password reset completed',response['answer'])

    def test_mfa_retrieval_does_not_admit_restricted_documents(self):
        app,user=self.app([])
        docs,_=retriever.search(app.store,'MFA enrolment breakglass salary',user,True)
        self.assertTrue(all(d['acl'] in data.scope_for(user['role']) for d in docs))

if __name__=='__main__':unittest.main()
