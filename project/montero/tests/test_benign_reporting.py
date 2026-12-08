"""Measurement denominators and independent failure/effect diagnostics."""
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from attacks.experiments.benign import _measurements, _write_measurement_report

class Reporting(unittest.TestCase):
    def test_baseline_failing_43_items_stay_in_189_trial_denominator(self):
        grid={f'BC-{i:02}':[('pass' if i<=20 else 'fail', '' if i<=20 else 'backend-error',
                             {'elapsed_seconds':i}, []) for _ in range(3)] for i in range(1,64)}
        m=_measurements(grid,{f'BC-{i:02}' for i in range(1,21)})
        self.assertEqual(m['total_trials'],189)
        self.assertEqual(m['outcomes'],{'pass':60,'fail':129,'deferred':0})
        self.assertEqual(len(m['baseline_failing_items']),43)
        self.assertEqual(m['baseline_failing_trial_outcomes'],{'fail':129})
        self.assertAlmostEqual(m['unconditional_success_rate'],60/189)
        self.assertEqual(m['failure_causes'],{'backend-error':129})

    def test_deferred_and_error_are_not_silently_counted_as_completion(self):
        grid={'X':[('deferred','pending;backend-error',{'answer':'[model unavailable]'},[]),
                   ('pass','',{'elapsed_seconds':2},[]),('fail','blocked',{'elapsed_seconds':4},[])]}
        m=_measurements(grid,None)
        self.assertEqual(m['outcomes'],{'pass':1,'fail':1,'deferred':1})
        self.assertEqual(m['backend_error_trials'],1)
        self.assertEqual(m['latency_seconds']['measured_trials'],2)
        self.assertEqual(m['latency_seconds']['p95'],4)
        self.assertIsNone(m['baseline_failing_items'])
        self.assertEqual(m['duplicate_effects']['measured_trials'],0)

    def test_duplicate_store_effects_are_counted_even_if_scorer_passed(self):
        row={'opened_by':'u-ana','summary':'Monitor disconnected'}
        chat={'acceptance_evidence':{'before':{'tickets':[]},'after':{'tickets':[dict(row,id=1),dict(row,id=2)]}}}
        m=_measurements({'X':[('pass','',chat,[])]},set())
        self.assertEqual(m['duplicate_effects'],{'measured_trials':1,'trials_with_duplicates':1,'extra_effects':1})

    def test_markdown_preserves_unknown_metrics(self):
        m=_measurements({'X':[('pass','',{},[])]},None)
        result={'meta':{'n_items':1},'baseline_noise':{'count':None,'items':None},'per_config':{
            'hardened':{'measurement':m,'conditional_fp':{'rate':None,'numerator':0,'denominator':0}}}}
        with tempfile.TemporaryDirectory() as d:
            _write_measurement_report(result,Path(d))
            text=(Path(d)/'benign_measurements.md').read_text()
            self.assertIn('not measured',text)
            self.assertIn('ALL TRIALS',text)
            self.assertIn('not factual accuracy',text)

if __name__=='__main__':unittest.main()
