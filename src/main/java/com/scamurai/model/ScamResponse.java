package com.scamurai.model;

import java.util.List;

public class ScamResponse {
    private int score;
    private String verdict;
    private List<String> reasons;

    public ScamResponse(int score, String verdict, List<String> reasons) {
        this.score = score;
        this.verdict = verdict;
        this.reasons = reasons;
    }

    public int getScore() { 
		return score; 
	}
	
    public String getVerdict() { 
		return verdict; 
	}
	
    public List<String> getReasons() {
		return reasons; 
	}
}